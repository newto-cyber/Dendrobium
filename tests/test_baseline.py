"""Tests for passive baseline WSTG checks and HTTP/TLS snapshot collection."""

from __future__ import annotations

from email import message_from_string
from http.client import HTTPMessage
import io
import json
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
import urllib.response

from dendrobium.config import load_settings
from dendrobium.models import load_catalog
from dendrobium.scanner.baseline.probe import (
    PassiveTargetSnapshot,
    ScanConnectionError,
    TLSHandshakeInfo,
    _TrackingRedirectHandler,
    collect_passive_snapshot,
)
from dendrobium.scanner.runner import run_baseline_scan


class _InMemoryHTTPHandler(urllib.request.HTTPHandler):
    """In-memory urllib HTTPHandler exercising real redirect, cookie, and HTTPError paths."""

    @staticmethod
    def _resp(
        url: str, code: int, reason: str, raw_headers: str, body: bytes = b""
    ) -> urllib.response.addinfourl:
        msg = message_from_string(raw_headers, _class=HTTPMessage)
        resp = urllib.response.addinfourl(io.BytesIO(body), msg, url, code)
        resp.msg = reason  # type: ignore[attr-defined]
        return resp

    def http_open(self, req: urllib.request.Request) -> urllib.response.addinfourl:
        url = req.full_url
        if url.endswith("/loop"):
            return self._resp(url, 302, "Found", "Location: http://test.local/loop\r\n\r\n")
        if url.endswith("/redirect"):
            return self._resp(
                url, 301, "Moved Permanently", "Location: http://test.local/final\r\n\r\n"
            )
        if url.endswith("/forbidden"):
            return self._resp(
                url,
                403,
                "Forbidden",
                "Server: Apache/2.4.58\r\nX-Content-Type-Options: nosniff\r\n\r\n",
                b"Forbidden",
            )
        return self._resp(
            url,
            200,
            "OK",
            "Server: nginx\r\n"
            "X-Frame-Options: DENY\r\n"
            "Set-Cookie: sid=secret_val_1; HttpOnly; SameSite=Lax\r\n"
            "Set-Cookie: prefs=dark; SameSite=Strict\r\n\r\n",
            b"OK",
        )


class TestBaselineChecks(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()

    def test_hardened_https_snapshot_passes_all_15_checks(self) -> None:
        snapshot = PassiveTargetSnapshot(
            requested_url="http://example.com",
            final_url="https://example.com/",
            status_code=200,
            redirect_chain=("http://example.com", "https://example.com/"),
            headers={
                "Server": "cloudflare",
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Access-Control-Allow-Origin": "https://app.example.com",
            },
            raw_set_cookies=(
                "__Host-sess=TOP_SECRET_VALUE_ABC; Secure; HttpOnly; SameSite=Strict",
            ),
            tls_info=TLSHandshakeInfo(
                host="example.com",
                port=443,
                protocol_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                cert_valid=True,
                cert_not_after="Dec 31 23:59:59 2027 GMT",
                legacy_protocols_accepted=(),
            ),
        )

        artifact = run_baseline_scan("http://example.com", snapshot=snapshot, catalog=self.catalog)
        self.assertEqual(len(artifact.findings), 15)
        failed = [f for f in artifact.findings if f.status == "fail"]
        self.assertEqual(failed, [])
        self.assertTrue(all(f.status == "pass" for f in artifact.findings))

        serialized = json.dumps(artifact.to_dict())
        self.assertNotIn("TOP_SECRET_VALUE_ABC", serialized)

    def test_vulnerable_https_snapshot_flags_expected_failures_and_escalations(self) -> None:
        probe_origin = load_settings(auto_discover=False).baseline.cors_probe_origin
        snapshot = PassiveTargetSnapshot(
            requested_url="https://insecure.example.com",
            final_url="https://insecure.example.com",
            status_code=200,
            headers={
                "Server": "nginx/1.18.0",
                "X-Powered-By": "Express",
                "Strict-Transport-Security": "max-age=300",
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
                "Referrer-Policy": "unsafe-url",
                "Access-Control-Allow-Origin": probe_origin,
                "Access-Control-Allow-Credentials": "true",
            },
            raw_set_cookies=("sessionid=SENSITIVE_COOKIE_TOKEN_999; SameSite=None",),
            sent_origin=probe_origin,
            tls_info=TLSHandshakeInfo(
                host="insecure.example.com",
                port=443,
                protocol_version="TLSv1.2",
                cipher_name="ECDHE-RSA-RC4-SHA",
                cipher_bits=128,
                cert_valid=False,
                cert_error="self-signed certificate",
                legacy_protocols_accepted=("TLSv1",),
            ),
        )

        artifact = run_baseline_scan(
            "https://insecure.example.com", snapshot=snapshot, catalog=self.catalog
        )
        by_id = {f.check_id: f for f in artifact.findings}

        self.assertEqual(by_id["INFO-SERVER-BANNER"].status, "fail")
        self.assertEqual(by_id["INFO-TECH-HEADER"].status, "fail")
        self.assertEqual(by_id["CONF-HSTS"].status, "fail")
        self.assertEqual(by_id["CONF-CSP"].status, "fail")
        self.assertEqual(by_id["CLNT-CLICKJACKING"].status, "fail")
        self.assertEqual(by_id["CONF-MIME-SNIFF"].status, "fail")
        self.assertEqual(by_id["CONF-REFERRER-POLICY"].status, "fail")
        self.assertEqual(by_id["CLNT-CORS"].status, "fail")
        self.assertEqual(by_id["CLNT-CORS"].severity, "high")
        self.assertEqual(by_id["CRYP-CLEARTEXT-HTTP"].status, "pass")
        self.assertEqual(by_id["CRYP-WEAK-TLS-PROTOCOL"].status, "fail")
        self.assertEqual(by_id["CRYP-WEAK-CIPHER"].status, "fail")
        self.assertEqual(by_id["CRYP-CERT-VALIDATION"].status, "fail")
        self.assertEqual(by_id["SESS-COOKIE-SECURE"].status, "fail")
        self.assertEqual(by_id["SESS-COOKIE-HTTPONLY"].status, "fail")
        self.assertEqual(by_id["SESS-COOKIE-SAMESITE"].status, "fail")

        serialized = json.dumps(artifact.to_dict())
        self.assertNotIn("SENSITIVE_COOKIE_TOKEN_999", serialized)
        self.assertIn("sessionid", serialized)

    def test_plain_http_without_cookies_marks_tls_hsts_and_cookies_not_applicable(self) -> None:
        snapshot = PassiveTargetSnapshot(
            requested_url="http://plain.example.com",
            final_url="http://plain.example.com/",
            status_code=200,
            headers={},
            raw_set_cookies=(),
            tls_info=None,
        )
        artifact = run_baseline_scan(
            "http://plain.example.com", snapshot=snapshot, catalog=self.catalog
        )
        by_id = {f.check_id: f for f in artifact.findings}

        self.assertEqual(by_id["CRYP-CLEARTEXT-HTTP"].status, "fail")
        self.assertEqual(by_id["CRYP-CLEARTEXT-HTTP"].severity, "high")
        self.assertEqual(by_id["CONF-HSTS"].status, "not_applicable")
        self.assertEqual(by_id["CRYP-WEAK-TLS-PROTOCOL"].status, "not_applicable")
        self.assertEqual(by_id["CRYP-WEAK-CIPHER"].status, "not_applicable")
        self.assertEqual(by_id["CRYP-CERT-VALIDATION"].status, "not_applicable")
        self.assertEqual(by_id["SESS-COOKIE-SECURE"].status, "not_applicable")
        self.assertEqual(by_id["SESS-COOKIE-HTTPONLY"].status, "not_applicable")
        self.assertEqual(by_id["SESS-COOKIE-SAMESITE"].status, "not_applicable")

    def test_collect_passive_snapshot_redirects_cookies_403_and_loop_limit(self) -> None:
        real_build_opener = urllib.request.build_opener

        def fake_build_opener(*handlers: object) -> urllib.request.OpenerDirector:
            tracker = next(h for h in handlers if isinstance(h, _TrackingRedirectHandler))
            return real_build_opener(tracker, _InMemoryHTTPHandler())

        with patch(
            "dendrobium.scanner.baseline.probe.urllib.request.build_opener", fake_build_opener
        ):
            snap = collect_passive_snapshot("http://test.local/redirect", timeout=5.0)
            self.assertEqual(snap.status_code, 200)
            self.assertEqual(snap.final_url, "http://test.local/final")
            self.assertEqual(
                snap.redirect_chain,
                ("http://test.local/redirect", "http://test.local/final"),
            )
            self.assertEqual(len(snap.raw_set_cookies), 2)
            self.assertEqual(snap.get_header("x-frame-options"), "DENY")

            snap_403 = collect_passive_snapshot("http://test.local/forbidden", timeout=5.0)
            self.assertEqual(snap_403.status_code, 403)
            self.assertEqual(snap_403.get_header("server"), "Apache/2.4.58")

            with self.assertRaises(ScanConnectionError):
                collect_passive_snapshot("http://test.local/loop", timeout=5.0)

    def test_baseline_scan_emits_progress_and_completion_summary(self) -> None:
        from dendrobium.reporting.console import print_scan_progress

        snapshot = PassiveTargetSnapshot(
            requested_url="http://plain.example.com",
            final_url="http://plain.example.com/",
            status_code=200,
            headers={},
            raw_set_cookies=(),
            tls_info=None,
        )
        progress_msgs: list[str] = []
        run_baseline_scan(
            "http://plain.example.com",
            snapshot=snapshot,
            catalog=self.catalog,
            on_progress=progress_msgs.append,
        )
        self.assertIn("Baseline Scan progress: 0%", progress_msgs)
        self.assertIn("Baseline Scan progress: 100%", progress_msgs)
        self.assertTrue(
            any(m.startswith("Baseline Scan complete (HTTP 200 ->") for m in progress_msgs)
        )

        buf = io.StringIO()
        for msg in progress_msgs:
            print_scan_progress(msg, verbose=False, stream=buf)
        rendered = buf.getvalue()
        self.assertIn("[*] Baseline Scan    100% [#########################]", rendered)
        self.assertIn("[*] Baseline Scan complete", rendered)


if __name__ == "__main__":
    unittest.main()
