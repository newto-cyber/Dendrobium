"""Tests for CWE-to-framework compliance scoring and historical scan evaluation."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from dendrobium.compliance import evaluate_compliance
from dendrobium.compliance.evaluator import load_mappings
from dendrobium.models import Finding, ScanArtifact, ScanMetadata, load_catalog
from dendrobium.reporting.exporter import export_artifact
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot, TLSHandshakeInfo
from dendrobium.scanner.runner import run_baseline_scan


class TestComplianceEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()

    def test_all_passing_baseline_achieves_100_percent_and_preserves_untested_scope(self) -> None:
        snapshot = PassiveTargetSnapshot(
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
        artifact = run_baseline_scan(
            "https://secure.example.com", snapshot=snapshot, catalog=self.catalog
        )
        report = evaluate_compliance(artifact, framework="all")

        self.assertEqual(report.overall_readiness_score, 100.0)
        self.assertEqual(len(report.frameworks), 3)
        for fw in report.frameworks:
            self.assertEqual(fw.readiness_score, 100.0)
            self.assertEqual(fw.failed_controls, 0)
            self.assertGreater(fw.passed_controls, 0)
            # Active-only controls (e.g. SQLi / authentication lockout) remain untested, not failed
            self.assertGreater(fw.untested_controls, 0)

    def test_weighted_severity_penalties_and_framework_scoping(self) -> None:
        fail_hsts = self.catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence="HSTS header absent",
        )
        pass_xcto = self.catalog.create_finding(
            "CONF-MIME-SNIFF",
            status="pass",
            evidence="X-Content-Type-Options: nosniff set",
        )
        na_cookie = self.catalog.create_finding(
            "SESS-COOKIE-SECURE",
            status="not_applicable",
            evidence="No cookies returned",
        )
        artifact = ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id="20261204-180500-aabbcc",
                target="https://example.com",
                scan_mode="baseline",
                timestamp_utc="2026-12-04T18:05:00Z",
                checks_executed=["WSTG-CONF-07", "WSTG-CONF-02", "WSTG-SESS-02"],
            ),
            findings=[fail_hsts, pass_xcto, na_cookie],
        )

        pci_report = evaluate_compliance(artifact, framework="pci-dss")
        self.assertEqual(len(pci_report.frameworks), 1)
        pci_fw = pci_report.frameworks[0]
        self.assertEqual(pci_fw.framework_key, "pci-dss")
        self.assertGreater(pci_fw.failed_controls, 0)
        self.assertGreater(pci_fw.passed_controls, 0)
        self.assertIsNotNone(pci_fw.readiness_score)
        assert pci_fw.readiness_score is not None
        self.assertGreater(pci_fw.readiness_score, 0.0)
        self.assertLess(pci_fw.readiness_score, 100.0)

        gap_ids = {g.control_id for g in pci_fw.failed_gaps}
        self.assertIn("8.3.2", gap_ids)

    def test_cwe_inheritance_and_compliance_export_formats(self) -> None:
        # CWE-89 (SQLi) + CWE-5 (inherits ASVS controls from CWE-319)
        sqli = Finding(
            wstg_id="WSTG-INPV-05",
            cwe_id="CWE-89",
            title="SQL Injection",
            status="fail",
            severity="critical",
            source="zap",
            evidence="Parameter id vulnerable",
            remediation="Use parameterized SQL queries.",
        )
        cleartext_j2ee = Finding(
            wstg_id="WSTG-CRYP-03",
            cwe_id="CWE-5",
            title="J2EE Misconfiguration: Data Transmission Without Encryption",
            status="fail",
            severity="high",
            source="zap",
            evidence="Unencrypted transport configured",
            remediation="Require TLS transport guarantee.",
        )
        artifact = ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id="20261204-180600-ddeeff",
                target="https://example.com",
                scan_mode="full",
                timestamp_utc="2026-12-04T18:06:00Z",
                checks_executed=["WSTG-INPV-05", "WSTG-CRYP-03"],
            ),
            findings=[sqli, cleartext_j2ee],
        )
        report = evaluate_compliance(artifact, framework="all")
        self.assertEqual(report.overall_readiness_score, 0.0)

        by_fw = {fw.framework_key: fw for fw in report.frameworks}
        self.assertIn("6.2.4", {g.control_id for g in by_fw["pci-dss"].failed_gaps})
        self.assertIn("A.8.28", {g.control_id for g in by_fw["iso27001"].failed_gaps})

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "comp.json"
            md_path = Path(tmp) / "comp.md"
            export_artifact(artifact, json_path, compliance_report=report)
            export_artifact(artifact, md_path, compliance_report=report)

            exported_json = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(exported_json["compliance"]["overall_readiness_score"], 0.0)
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("## Compliance Readiness", md_text)
            self.assertIn("PCI-DSS 4.0.1 Gaps", md_text)

    def test_opencre_wstg_mappings_unmapped_cwe_and_grouping_resolution(self) -> None:
        mappings = load_mappings()
        self.assertNotIn("CONF-HSTS", mappings.get("check_overrides", {}))
        self.assertIn("V14.4.5", mappings["wstg_mappings"]["WSTG-CONF-07"]["asvs"])

        # UNMAPPED CWE falls back to OpenCRE WSTG mapping without triggering CWE-200 controls
        unmapped_hsts = Finding(
            wstg_id="WSTG-CONF-07",
            cwe_id="UNMAPPED",
            title="HSTS Missing (No CWE Tag)",
            status="fail",
            severity="medium",
            source="zap",
            evidence="HSTS header absent",
            remediation="Set HSTS header.",
        )
        # Grouping CWEs resolve via canonical alias (CWE-264 -> CWE-284) and member aggregation (CWE-388)
        grouping_264 = Finding(
            wstg_id="WSTG-CLNT-07",
            cwe_id="CWE-264",
            title="Legacy Access Control Grouping",
            status="fail",
            severity="medium",
            source="zap",
            evidence="CORS misconfiguration",
            remediation="Restrict access controls.",
        )
        grouping_388 = Finding(
            wstg_id="WSTG-ERR-01",
            cwe_id="CWE-388",
            title="Error Handling Grouping",
            status="fail",
            severity="low",
            source="zap",
            evidence="Unhandled stack trace",
            remediation="Return generic error responses.",
        )
        artifact = ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id="20261217-120000-cre123",
                target="https://example.com",
                scan_mode="full",
                timestamp_utc="2026-12-17T12:00:00Z",
                checks_executed=["WSTG-CONF-07", "WSTG-CLNT-07", "WSTG-ERR-01"],
            ),
            findings=[unmapped_hsts, grouping_264, grouping_388],
        )
        report = evaluate_compliance(artifact, framework="all", mappings_data=mappings)
        by_fw = {fw.framework_key: fw for fw in report.frameworks}
        asvs_gaps = {g.control_id for g in by_fw["asvs"].failed_gaps}
        pci_gaps = {g.control_id for g in by_fw["pci-dss"].failed_gaps}
        iso_gaps = {g.control_id for g in by_fw["iso27001"].failed_gaps}

        self.assertIn("V14.4.5", asvs_gaps)
        self.assertIn("6.2.4", pci_gaps)
        self.assertIn("A.8.3", iso_gaps)

        # Verify UNMAPPED alone does NOT trigger CWE-200's ISO A.5.32 / A.8.12 controls
        unmapped_only = ScanArtifact(
            scan_metadata=artifact.scan_metadata,
            findings=[unmapped_hsts],
        )
        iso_only = evaluate_compliance(unmapped_only, framework="iso27001", mappings_data=mappings)
        iso_only_gaps = {g.control_id for g in iso_only.frameworks[0].failed_gaps}
        self.assertNotIn("A.8.12", iso_only_gaps)


if __name__ == "__main__":
    unittest.main()
