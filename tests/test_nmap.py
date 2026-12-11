"""Unit tests for Nmap command building, XML parsing, finding upgrades, and compliance."""

from __future__ import annotations

import unittest

from dendrobium.compliance import evaluate_compliance
from dendrobium.config import NmapSettings, load_settings
from dendrobium.models import load_catalog
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot, TLSHandshakeInfo
from dendrobium.scanner.nmap import (
    NmapClient,
    NmapScannerError,
    apply_nmap_results,
    build_nmap_command,
    parse_nmap_xml,
)
from dendrobium.scanner.runner import run_baseline_scan

_SAMPLE_VULNERABLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0"/>
        <script id="ssl-enum-ciphers" output="...">
          <table key="TLSv1.0">
            <table key="ciphers">
              <table>
                <elem key="name">TLS_RSA_WITH_3DES_EDE_CBC_SHA</elem>
                <elem key="strength">C</elem>
              </table>
            </table>
            <elem key="least strength">C</elem>
          </table>
          <table key="TLSv1.2">
            <table key="ciphers">
              <table>
                <elem key="name">TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</elem>
                <elem key="strength">A</elem>
              </table>
            </table>
            <elem key="least strength">A</elem>
          </table>
          <elem key="least strength">C</elem>
        </script>
        <script id="ssl-cert" output="...">
          <table key="subject"><elem key="commonName">app.example.com</elem></table>
          <table key="issuer"><elem key="commonName">Example Root CA</elem></table>
          <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table>
          <elem key="sig_algo">sha1WithRSAEncryption</elem>
          <table key="validity"><elem key="notAfter">2027-06-01T00:00:00</elem></table>
        </script>
        <script id="ssl-dh-params" output="VULNERABLE: Weak Diffie-Hellman parameters">
          <table key="CVE-2015-4000">
            <elem key="title">Transport Layer Security (TLS) Services LOGJAM Vulnerability</elem>
            <elem key="state">VULNERABLE</elem>
          </table>
        </script>
        <script id="http-methods" output="Supported Methods: GET HEAD POST TRACE&#xa;Potentially risky methods: TRACE">
          <table key="Supported Methods">
            <elem>GET</elem>
            <elem>HEAD</elem>
            <elem>POST</elem>
            <elem>TRACE</elem>
          </table>
          <table key="Potentially risky methods">
            <elem>TRACE</elem>
          </table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>
"""

_SAMPLE_HARDENED_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https"/>
        <script id="ssl-enum-ciphers" output="...">
          <table key="TLSv1.3">
            <table key="ciphers">
              <table>
                <elem key="name">TLS_AES_256_GCM_SHA384</elem>
                <elem key="strength">A</elem>
              </table>
            </table>
            <elem key="least strength">A</elem>
          </table>
          <elem key="least strength">A</elem>
        </script>
        <script id="ssl-cert" output="...">
          <table key="subject"><elem key="commonName">example.com</elem></table>
          <table key="issuer"><elem key="commonName">Trusted CA</elem></table>
          <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">2048</elem></table>
          <elem key="sig_algo">sha256WithRSAEncryption</elem>
          <table key="validity"><elem key="notAfter">2028-01-01T00:00:00</elem></table>
        </script>
        <script id="http-methods" output="Supported Methods: GET HEAD POST">
          <table key="Supported Methods">
            <elem>GET</elem>
            <elem>HEAD</elem>
            <elem>POST</elem>
          </table>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNmapIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()

    def _hardened_https_snapshot(
        self, *, requested_url: str = "https://example.com"
    ) -> PassiveTargetSnapshot:
        return PassiveTargetSnapshot(
            requested_url=requested_url,
            final_url="https://example.com/",
            status_code=200,
            headers={
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
            raw_set_cookies=("sid=secret; Secure; HttpOnly; SameSite=Strict",),
            tls_info=TLSHandshakeInfo(
                host="example.com",
                port=443,
                protocol_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                cert_valid=True,
                cert_not_after="Jan  1 00:00:00 2028 GMT",
                legacy_protocols_accepted=(),
            ),
        )

    def test_build_nmap_command_for_https_http_and_safe_path(self) -> None:
        cmd_https, host, port, is_https = build_nmap_command(
            "nmap",
            "https://app.example.com/api/v1",
            scripts=("ssl-enum-ciphers", "ssl-cert", "ssl-dh-params", "http-methods"),
            check_exposed_http_port=True,
        )
        self.assertEqual(host, "app.example.com")
        self.assertEqual(port, 443)
        self.assertTrue(is_https)
        self.assertEqual(
            cmd_https,
            [
                "nmap",
                "-Pn",
                "-sT",
                "-p",
                "80,443",
                "--script",
                "ssl-enum-ciphers,ssl-cert,ssl-dh-params,http-methods",
                "--script-args",
                "http-methods.url-path=/api/v1",
                "-oX",
                "-",
                "app.example.com",
            ],
        )

        cmd_http, host_http, port_http, is_https_http = build_nmap_command(
            "nmap",
            "http://localhost:3000",
            scripts=("ssl-enum-ciphers", "ssl-cert", "http-methods"),
            check_exposed_http_port=True,
        )
        self.assertEqual(host_http, "localhost")
        self.assertEqual(port_http, 3000)
        self.assertFalse(is_https_http)
        self.assertNotIn("ssl-enum-ciphers", " ".join(cmd_http))
        self.assertIn("+http-methods", cmd_http)

        cmd_custom_https, _, port_custom_https, is_https_custom = build_nmap_command(
            "nmap",
            "https://localhost:8443",
            scripts=("ssl-enum-ciphers", "ssl-cert", "http-methods"),
            check_exposed_http_port=True,
        )
        self.assertEqual(port_custom_https, 8443)
        self.assertTrue(is_https_custom)
        self.assertIn("+ssl-enum-ciphers,+ssl-cert,+http-methods", cmd_custom_https)

        with self.assertRaises(NmapScannerError):
            build_nmap_command(
                "nmap",
                "https://-badhost.example.com",
                scripts=("http-methods",),
                check_exposed_http_port=True,
            )

    def test_parse_nmap_xml_and_upgrade_findings_vs_native_blind_spot(self) -> None:
        parsed = parse_nmap_xml(
            _SAMPLE_VULNERABLE_NMAP_XML,
            host="example.com",
            target_port=443,
            is_https=True,
            configured_scripts=("ssl-enum-ciphers", "ssl-cert", "ssl-dh-params", "http-methods"),
        )
        self.assertEqual(parsed.ports[80].state, "open")
        self.assertEqual(parsed.tls.protocols, ("TLSv1.0", "TLSv1.2"))
        self.assertEqual(parsed.tls.cert_pubkey_bits, 1024)
        self.assertEqual(parsed.tls.cert_sig_algo, "sha1WithRSAEncryption")
        self.assertTrue(parsed.tls.dh_vulnerable)
        self.assertEqual(parsed.http_methods.risky_methods, ("TRACE",))

        # Native Python TLS negotiated TLSv1.3 + AES-256-GCM (passes natively),
        # but Nmap uncovered weak TLSv1.0/3DES, 1024-bit SHA-1 cert, LOGJAM DH, TRACE, and port 80.
        snap = self._hardened_https_snapshot(requested_url="https://example.com")
        native_only = run_baseline_scan(
            "https://example.com",
            settings=load_settings(auto_discover=False, nmap_mode="never"),
            snapshot=snap,
            catalog=self.catalog,
        )
        by_id_native = {f.check_id: f for f in native_only.findings}
        self.assertEqual(by_id_native["CRYP-WEAK-CIPHER"].status, "pass")
        self.assertEqual(by_id_native["CRYP-WEAK-TLS-PROTOCOL"].status, "pass")

        upgraded = apply_nmap_results(native_only.findings, snap, parsed, self.catalog)
        by_id = {f.check_id: f for f in upgraded}
        self.assertEqual(by_id["CRYP-WEAK-TLS-PROTOCOL"].status, "fail")
        self.assertEqual(by_id["CRYP-WEAK-TLS-PROTOCOL"].source, "nmap")
        self.assertEqual(by_id["CRYP-WEAK-CIPHER"].status, "fail")
        self.assertIn("TLS_RSA_WITH_3DES_EDE_CBC_SHA", by_id["CRYP-WEAK-CIPHER"].evidence)
        self.assertEqual(by_id["CRYP-CERT-VALIDATION"].status, "fail")
        self.assertIn("1024-bit", by_id["CRYP-CERT-VALIDATION"].evidence)
        self.assertEqual(by_id["CRYP-WEAK-DH-PARAMS"].status, "fail")
        self.assertEqual(by_id["CONF-HTTP-METHODS"].status, "fail")
        self.assertIn("TRACE", by_id["CONF-HTTP-METHODS"].evidence)
        self.assertEqual(by_id["CRYP-EXPOSED-HTTP-PORT"].status, "fail")

    def test_hardened_nmap_scan_and_redirect_pass_with_compliance_coverage(self) -> None:
        parsed = parse_nmap_xml(
            _SAMPLE_HARDENED_NMAP_XML,
            host="example.com",
            target_port=443,
            is_https=True,
            configured_scripts=("ssl-enum-ciphers", "ssl-cert", "ssl-dh-params", "http-methods"),
        )
        snap = self._hardened_https_snapshot(requested_url="http://example.com")
        artifact = run_baseline_scan(
            "http://example.com",
            settings=load_settings(auto_discover=False),
            snapshot=snap,
            nmap_result=parsed,
            catalog=self.catalog,
        )
        by_id = {f.check_id: f for f in artifact.findings}
        self.assertEqual(len(artifact.findings), 18)
        self.assertEqual(by_id["CRYP-WEAK-CIPHER"].status, "pass")
        self.assertEqual(by_id["CRYP-WEAK-CIPHER"].source, "nmap")
        self.assertEqual(by_id["CRYP-WEAK-DH-PARAMS"].status, "pass")
        self.assertEqual(by_id["CONF-HTTP-METHODS"].status, "pass")
        self.assertEqual(by_id["CRYP-EXPOSED-HTTP-PORT"].status, "pass")
        self.assertIn("WSTG-CONF-06", artifact.scan_metadata.checks_executed)

        report = evaluate_compliance(artifact)
        self.assertEqual(report.overall_readiness_score, 100.0)

    def test_nmap_client_auto_fallback_vs_always_error_and_execution(self) -> None:
        auto_cfg = NmapSettings(
            mode="auto",
            binary_path="",
            timeout=30.0,
            scripts=("ssl-enum-ciphers", "http-methods"),
            check_exposed_http_port=True,
        )
        msgs: list[str] = []
        client_missing_auto = NmapClient(auto_cfg, binary_resolver=lambda _p: None)
        self.assertIsNone(
            client_missing_auto.scan_target("https://example.com", on_progress=msgs.append)
        )
        self.assertTrue(any("using native Python TLS checks" in m for m in msgs))

        always_cfg = NmapSettings(
            mode="always",
            binary_path="",
            timeout=30.0,
            scripts=("ssl-enum-ciphers",),
            check_exposed_http_port=True,
        )
        client_missing_always = NmapClient(always_cfg, binary_resolver=lambda _p: None)
        with self.assertRaises(NmapScannerError):
            client_missing_always.scan_target("https://example.com")

        run_msgs: list[str] = []
        client_ok = NmapClient(
            always_cfg,
            binary_resolver=lambda _p: "/usr/bin/nmap",
            runner_fn=lambda cmd, timeout: (0, _SAMPLE_HARDENED_NMAP_XML, ""),
        )
        res = client_ok.scan_target("https://example.com", on_progress=run_msgs.append)
        self.assertIsNotNone(res)
        self.assertIn("Nmap Scan progress: 0%", run_msgs)
        self.assertIn("Nmap Scan progress: 100%", run_msgs)
        self.assertTrue(any(m.startswith("Nmap Scan complete") for m in run_msgs))


if __name__ == "__main__":
    unittest.main()
