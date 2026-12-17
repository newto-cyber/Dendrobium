"""Tests for OWASP ZAP REST client, alert normalization, and full-scan compliance."""

from __future__ import annotations

import io
import json
from pathlib import Path
import unittest
import urllib.error
import urllib.parse

from dendrobium.compliance import evaluate_compliance
from dendrobium.models import load_catalog
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot, TLSHandshakeInfo
from dendrobium.scanner.runner import run_baseline_scan, run_full_scan
from dendrobium.scanner.zap.client import ZapAuthError, ZapClient, ZapConfig, ZapScannerError
from dendrobium.scanner.zap.daemon import ManagedZapDaemon, build_zap_daemon_command
from dendrobium.scanner.zap.normalizer import normalize_zap_alerts


class TestZapNormalizerAndClient(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()

    def test_normalizer_deduplicates_consolidates_promotes_critical_and_synthesizes_passes(
        self,
    ) -> None:
        raw_alerts = [
            # Covered by native CONF-HSTS -> should be deduplicated
            {
                "pluginId": "10035",
                "alertRef": "10035-1",
                "name": "Strict-Transport-Security Header Not Set",
                "risk": "Low",
                "confidence": "High",
                "cweid": "319",
                "url": "https://example.com/",
            },
            # False positive -> should be ignored
            {
                "pluginId": "90020",
                "name": "Remote OS Command Injection",
                "risk": "High",
                "confidence": "False Positive",
                "cweid": "78",
                "url": "https://example.com/ping",
            },
            # SQLi High + High confidence -> promoted to critical
            {
                "pluginId": "40018",
                "alertRef": "40018",
                "name": "SQL Injection",
                "risk": "High",
                "confidence": "High",
                "cweid": "89",
                "method": "POST",
                "url": "https://example.com/login",
                "param": "username",
                "evidence": "SQL syntax error",
                "solution": "<p>Use <b>prepared statements</b> &amp; parameterized queries.</p>",
                "tags": {"WSTG-v42-INPV-05": "https://owasp.org/wstg"},
            },
            # Reflected XSS across 3 URLs -> consolidated into 1 finding
            {
                "pluginId": "40012",
                "alertRef": "40012",
                "name": "Cross Site Scripting (Reflected)",
                "riskcode": "3",
                "riskdesc": "High (Medium)",
                "cweid": "79",
                "method": "GET",
                "url": "https://example.com/search?q=1",
                "param": "q",
                "solution": "<p>Encode output.</p>",
            },
            {
                "pluginId": "40012",
                "alertRef": "40012",
                "name": "Cross Site Scripting (Reflected)",
                "risk": "High",
                "confidence": "Medium",
                "cweid": "79",
                "method": "GET",
                "url": "https://example.com/profile?tab=1",
                "param": "tab",
                "solution": "<p>Encode output.</p>",
            },
            {
                "pluginId": "40012",
                "alertRef": "40012",
                "name": "Cross Site Scripting (Reflected)",
                "risk": "High",
                "confidence": "Medium",
                "cweid": "79",
                "method": "GET",
                "url": "https://example.com/help?topic=1",
                "param": "topic",
                "solution": "<p>Encode output.</p>",
            },
            # Informational alert -> status='info'
            {
                "pluginId": "10027",
                "name": "Information Disclosure - Suspicious Comments",
                "risk": "Informational",
                "confidence": "Medium",
                "cweid": "615",
                "url": "https://example.com/app.js",
            },
        ]

        findings = normalize_zap_alerts(raw_alerts, catalog=self.catalog)
        by_check = {f.check_id: f for f in findings if f.check_id}

        # Native HSTS and False Positive Command Injection were skipped
        self.assertNotIn("ZAP-10035-1", by_check)
        self.assertNotIn("ZAP-90020", by_check)

        # SQLi promoted to critical and HTML stripped from remediation
        sqli = by_check["ZAP-40018"]
        self.assertEqual(sqli.status, "fail")
        self.assertEqual(sqli.severity, "critical")
        self.assertEqual(sqli.wstg_id, "WSTG-INPV-05")
        self.assertEqual(sqli.cwe_id, "CWE-89")
        self.assertEqual(sqli.remediation, "Use prepared statements & parameterized queries.")

        # XSS consolidated with [+1 more instance(s)]
        xss = by_check["ZAP-40012"]
        self.assertEqual(xss.status, "fail")
        self.assertEqual(xss.severity, "high")
        self.assertIn("[+1 more instance(s)]", xss.evidence)

        # Info finding preserved as status='info'
        info_finding = by_check["ZAP-10027"]
        self.assertEqual(info_finding.status, "info")
        self.assertEqual(info_finding.severity, "info")

        # Clean active passes: SQLi and XSS failed so ACT-SQLI & ACT-XSS must NOT pass,
        # while ACT-CMDI, ACT-XXE, ACT-PATH-TRAVERSAL, ACT-CSRF, ACT-SENSITIVE-FILES pass!
        self.assertNotIn("ACT-SQLI", by_check)
        self.assertNotIn("ACT-XSS", by_check)
        for clean_id in (
            "ACT-CMDI",
            "ACT-XXE",
            "ACT-PATH-TRAVERSAL",
            "ACT-CSRF",
            "ACT-SENSITIVE-FILES",
        ):
            self.assertIn(clean_id, by_check)
            self.assertEqual(by_check[clean_id].status, "pass")
            self.assertEqual(by_check[clean_id].source, "zap")

    def test_zap_client_workflow_api_key_header_and_timeout_stop(self) -> None:
        seen_urls: list[str] = []
        seen_headers: list[dict[str, str]] = []
        spider_polls = iter(["45", "100"])
        pscan_polls = iter(["2", "0", "0"])
        ascan_polls = iter(["30", "60", "60", "60", "60"])
        clock_ticks = iter([0.0, 1.0, 2.0, 10.0, 11.0, 12.0, 30.0, 40.0, 50.0, 60.0])

        def fake_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
            seen_urls.append(url)
            seen_headers.append(dict(headers))
            path = urllib.parse.urlparse(url).path
            if path.endswith("/core/view/version/"):
                return json.dumps({"version": "2.15.0"}).encode("utf-8")
            if path.endswith("/core/action/accessUrl/"):
                return json.dumps({"Result": "OK"}).encode("utf-8")
            if path.endswith("/spider/action/scan/"):
                return json.dumps({"scan": "1"}).encode("utf-8")
            if path.endswith("/spider/view/status/"):
                return json.dumps({"status": next(spider_polls)}).encode("utf-8")
            if path.endswith("/pscan/view/recordsToScan/"):
                return json.dumps({"recordsToScan": next(pscan_polls)}).encode("utf-8")
            if path.endswith("/ascan/view/scanners/"):
                return json.dumps({"scanners": [{"id": "40018", "enabled": "true"}]}).encode(
                    "utf-8"
                )
            if path.endswith("/ascan/action/scan/"):
                return json.dumps({"scan": "7"}).encode("utf-8")
            if path.endswith("/ascan/view/status/"):
                return json.dumps({"status": next(ascan_polls)}).encode("utf-8")
            if path.endswith("/ascan/action/stop/"):
                return json.dumps({"Result": "OK"}).encode("utf-8")
            if path.endswith("/core/view/alerts/"):
                return json.dumps(
                    {"alerts": [{"pluginId": "40018", "risk": "High", "cweid": "89"}]}
                ).encode("utf-8")
            raise AssertionError(f"Unexpected ZAP endpoint: {path}")

        cfg = ZapConfig(
            base_url="http://127.0.0.1:8090",
            api_key="super-secret-zap-key",
            spider_timeout=30.0,
            pscan_timeout=30.0,
            ascan_timeout=15.0,
            poll_interval=0.0,
        )
        progress_msgs: list[str] = []
        client = ZapClient(
            cfg,
            http_get=fake_get,
            sleep_fn=lambda _: None,
            clock_fn=lambda: next(clock_ticks),
        )
        alerts = client.scan_target("https://example.com/app", on_progress=progress_msgs.append)

        self.assertEqual(len(alerts), 1)
        # API key sent strictly via header, never in URL query string
        self.assertTrue(all("super-secret-zap-key" not in u for u in seen_urls))
        self.assertTrue(all(h.get("X-ZAP-API-Key") == "super-secret-zap-key" for h in seen_headers))
        # Active scan hit deadline and called /ascan/action/stop/
        self.assertTrue(any("/ascan/action/stop/" in u for u in seen_urls))
        self.assertTrue(any("v2.15.0" in m for m in progress_msgs))

    def test_zap_client_raises_clear_errors_on_unreachable_or_403(self) -> None:
        def fail_conn(url: str, headers: dict[str, str], timeout: float) -> bytes:
            raise urllib.error.URLError("Connection refused")

        client = ZapClient(ZapConfig(base_url="http://127.0.0.1:8080"), http_get=fail_conn)
        with self.assertRaises(ZapScannerError) as ctx:
            client.get_version()
        self.assertIn("Unable to reach OWASP ZAP daemon", str(ctx.exception))

        def fail_auth(url: str, headers: dict[str, str], timeout: float) -> bytes:
            raise urllib.error.HTTPError(
                url,
                403,
                "Forbidden",
                None,
                io.BytesIO(b'{"code":"bad_api_key"}'),  # type: ignore[arg-type]
            )

        client_403 = ZapClient(
            ZapConfig(base_url="http://127.0.0.1:8080", api_key="wrong"), http_get=fail_auth
        )
        with self.assertRaises(ZapAuthError) as ctx_403:
            client_403.get_version()
        self.assertIn("--zap-api-key", str(ctx_403.exception))

    def test_zap_client_external_url_connects_directly(self) -> None:
        seen_urls: list[str] = []
        seen_headers: list[dict[str, str]] = []

        def fake_get_8090(url: str, headers: dict[str, str], timeout: float) -> bytes:
            seen_urls.append(url)
            seen_headers.append(dict(headers))
            parsed = urllib.parse.urlparse(url)
            if parsed.port != 8090:
                raise AssertionError(f"Expected port 8090, got {url}")
            if parsed.path.endswith("/core/view/version/"):
                return json.dumps({"version": "2.17.1"}).encode("utf-8")
            if parsed.path.endswith("/core/action/accessUrl/"):
                return json.dumps({"Result": "OK"}).encode("utf-8")
            if parsed.path.endswith(("/spider/action/scan/", "/ascan/action/scan/")):
                return json.dumps({"scan": "1"}).encode("utf-8")
            if parsed.path.endswith(("/spider/view/status/", "/ascan/view/status/")):
                return json.dumps({"status": "100"}).encode("utf-8")
            if parsed.path.endswith("/pscan/view/recordsToScan/"):
                return json.dumps({"recordsToScan": "0"}).encode("utf-8")
            if parsed.path.endswith("/ascan/view/scanners/"):
                return json.dumps({"scanners": []}).encode("utf-8")
            if parsed.path.endswith("/core/view/alerts/"):
                return json.dumps({"alerts": []}).encode("utf-8")
            raise AssertionError(f"Unexpected path: {parsed.path}")

        ext_cfg = ZapConfig(
            base_url="http://127.0.0.1:8090",
            api_key="docker-key",
            poll_interval=0.0,
        )
        client = ZapClient(ext_cfg, http_get=fake_get_8090, sleep_fn=lambda _: None)
        alerts = client.scan_target("http://localhost:3000")
        self.assertEqual(alerts, [])
        self.assertTrue(all(h.get("X-ZAP-API-Key") == "docker-key" for h in seen_headers))
        self.assertTrue(
            any(u.startswith("http://127.0.0.1:8090/JSON/core/view/alerts/") for u in seen_urls)
        )

    def test_full_scan_expands_compliance_coverage_over_baseline(self) -> None:
        hardened_snap = PassiveTargetSnapshot(
            requested_url="https://secure.example.com",
            final_url="https://secure.example.com/",
            status_code=200,
            headers={
                "Server": "cloudflare",
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
            raw_set_cookies=("sess=redacted; Secure; HttpOnly; SameSite=Strict",),
            tls_info=TLSHandshakeInfo(
                host="secure.example.com",
                port=443,
                protocol_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                cert_valid=True,
            ),
        )
        base_artifact = run_baseline_scan(
            "https://secure.example.com", snapshot=hardened_snap, catalog=self.catalog
        )
        full_artifact = run_full_scan(
            "https://secure.example.com",
            snapshot=hardened_snap,
            raw_zap_alerts=[],
            catalog=self.catalog,
        )

        self.assertEqual(full_artifact.scan_metadata.scan_mode, "full")
        base_comp = evaluate_compliance(base_artifact, framework="all")
        full_comp = evaluate_compliance(full_artifact, framework="all")

        self.assertEqual(full_comp.overall_readiness_score, 100.0)
        base_passed = sum(fw.passed_controls for fw in base_comp.frameworks)
        full_passed = sum(fw.passed_controls for fw in full_comp.frameworks)
        self.assertGreater(full_passed, base_passed)

    def test_build_zap_daemon_command_and_managed_lifecycle(self) -> None:
        zap_home = Path.cwd() / "zap-home"
        cmd = build_zap_daemon_command(
            r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
            port=54321,
            api_key="ephemeral-key-123",
            zap_home_dir=zap_home,
        )
        self.assertEqual(cmd[0], r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat")
        self.assertIn("-daemon", cmd)
        self.assertIn("127.0.0.1", cmd)
        self.assertIn("54321", cmd)
        self.assertIn(str(zap_home), cmd)
        self.assertIn("api.key=ephemeral-key-123", cmd)
        self.assertIn("start.checkForUpdates=false", cmd)
        self.assertIn("start.checkAddonUpdates=false", cmd)

        class _FakeProc:
            def __init__(self, *, exit_early: bool = False) -> None:
                self.pid = 4242
                self._exit_early = exit_early
                self._alive = not exit_early
                self.wait_called = False

            def poll(self) -> int | None:
                if self._exit_early:
                    return 1
                return None if self._alive else 0

            def wait(self, timeout: float | None = None) -> int:
                self.wait_called = True
                self._alive = False
                return 0

        fake_proc = _FakeProc()
        seen_urls: list[str] = []
        seen_headers: list[dict[str, str]] = []
        attempts = 0

        def fake_http_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
            nonlocal attempts
            seen_urls.append(url)
            seen_headers.append(dict(headers))
            if url.endswith("/JSON/core/view/version/"):
                attempts += 1
                if attempts == 1:
                    raise urllib.error.URLError("Starting")
                return json.dumps({"version": "2.17.1"}).encode("utf-8")
            if url.endswith("/JSON/core/action/shutdown/"):
                return json.dumps({"Result": "OK"}).encode("utf-8")
            raise AssertionError(f"Unexpected URL: {url}")

        progress: list[str] = []
        with ManagedZapDaemon(
            "zap.sh",
            startup_timeout=10.0,
            on_progress=progress.append,
            popen_fn=lambda *a, **kw: fake_proc,
            http_get=fake_http_get,
            port_picker=lambda: 54321,
            sleep_fn=lambda _: None,
        ) as daemon:
            self.assertEqual(daemon.base_url, "http://127.0.0.1:54321")
            self.assertEqual(daemon.version, "2.17.1")
            self.assertTrue(len(daemon.api_key) == 32)
            self.assertTrue(all(h.get("X-ZAP-API-Key") == daemon.api_key for h in seen_headers))

        self.assertTrue(any(u.endswith("/JSON/core/action/shutdown/") for u in seen_urls))
        self.assertTrue(fake_proc.wait_called)
        self.assertTrue(any("Starting headless OWASP ZAP daemon" in m for m in progress))
        self.assertTrue(any("Stopping temporary headless OWASP ZAP daemon" in m for m in progress))

        # Premature exit raises ZapScannerError cleanly
        with self.assertRaises(ZapScannerError):
            with ManagedZapDaemon(
                "zap.sh",
                startup_timeout=10.0,
                popen_fn=lambda *a, **kw: _FakeProc(exit_early=True),
                http_get=fake_http_get,
                port_picker=lambda: 54322,
                sleep_fn=lambda _: None,
            ):
                pass

    def test_zap_client_managed_headless_default_and_missing_binary_error(self) -> None:
        daemon_state = {"entered": 0, "exited": 0}
        seen_api_keys: list[str] = []

        class _FakeDaemon:
            def __init__(self, binary: str, **kwargs: object) -> None:
                self.base_url = "http://127.0.0.1:55555"
                self.api_key = "one-time-ephemeral-key"
                self.version = "2.17.1"

            def __enter__(self) -> _FakeDaemon:
                daemon_state["entered"] += 1
                return self

            def __exit__(self, *args: object) -> None:
                daemon_state["exited"] += 1

        def fake_http(url: str, headers: dict[str, str], timeout: float) -> bytes:
            parsed = urllib.parse.urlparse(url)
            if parsed.port != 55555:
                raise AssertionError(f"Expected ephemeral daemon port 55555, got {url}")
            seen_api_keys.append(headers.get("X-ZAP-API-Key", ""))
            if parsed.path.endswith("/core/action/accessUrl/"):
                return json.dumps({"Result": "OK"}).encode("utf-8")
            if parsed.path.endswith(("/spider/action/scan/", "/ascan/action/scan/")):
                return json.dumps({"scan": "1"}).encode("utf-8")
            if parsed.path.endswith(("/spider/view/status/", "/ascan/view/status/")):
                return json.dumps({"status": "100"}).encode("utf-8")
            if parsed.path.endswith("/pscan/view/recordsToScan/"):
                return json.dumps({"recordsToScan": "0"}).encode("utf-8")
            if parsed.path.endswith("/ascan/view/scanners/"):
                return json.dumps({"scanners": []}).encode("utf-8")
            if parsed.path.endswith("/core/view/alerts/"):
                return json.dumps({"alerts": []}).encode("utf-8")
            raise AssertionError(f"Unexpected request: {url}")

        managed_cfg = ZapConfig(base_url="", api_key="", poll_interval=0.0)
        client = ZapClient(
            managed_cfg,
            http_get=fake_http,
            sleep_fn=lambda _: None,
            daemon_factory=_FakeDaemon,
            binary_resolver=lambda _p: "zap.bat",
        )
        alerts = client.scan_target("http://localhost:3000")
        self.assertEqual(alerts, [])
        self.assertEqual(daemon_state, {"entered": 1, "exited": 1})
        self.assertTrue(seen_api_keys)
        self.assertTrue(all(k == "one-time-ephemeral-key" for k in seen_api_keys))

        # Missing binary raises actionable ZapScannerError
        missing_client = ZapClient(
            managed_cfg,
            daemon_factory=_FakeDaemon,
            binary_resolver=lambda _p: None,
        )
        with self.assertRaises(ZapScannerError) as ctx:
            missing_client.scan_target("http://localhost:3000")
        self.assertIn("--zap-bin", str(ctx.exception))

    def test_unmapped_cwe_passive_dedup_and_active_scanner_scoping(self) -> None:
        raw_alerts = [
            # Non-info alert with missing CWE becomes UNMAPPED (never polluted into CWE-200)
            {
                "pluginId": "999999",
                "name": "Custom Plugin Alert Without CWE",
                "risk": "Low",
                "confidence": "High",
                "tags": {"WSTG-v42-CONF-07": "https://owasp.org/wstg"},
                "url": "https://example.com/",
            },
            # Passive ZAP alert 10035 has cweid 319 + WSTG-CONF-07 -> deduped against CONF-HSTS even if CWE alias used
            {
                "pluginId": "10035",
                "alertRef": "10035-1",
                "name": "Strict-Transport-Security Header Not Set",
                "risk": "Low",
                "confidence": "High",
                "cweid": "319",
                "url": "https://example.com/",
            },
        ]
        # Only SQLi scanner (40018) enabled -> only ACT-SQLI active pass should be synthesized
        findings = normalize_zap_alerts(
            raw_alerts,
            catalog=self.catalog,
            executed_zap_plugins=["40018"],
        )
        by_check = {f.check_id: f for f in findings if f.check_id}

        self.assertIn("ZAP-999999", by_check)
        self.assertEqual(by_check["ZAP-999999"].cwe_id, "UNMAPPED")
        self.assertEqual(by_check["ZAP-999999"].wstg_id, "WSTG-CONF-07")

        self.assertIn("ACT-SQLI", by_check)
        self.assertEqual(by_check["ACT-SQLI"].status, "pass")
        self.assertNotIn("ACT-XSS", by_check)


if __name__ == "__main__":
    unittest.main()
