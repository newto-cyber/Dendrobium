"""Unit tests for the compiled Technical-to-CWE database, compliance mappings, and scan schemas."""

from __future__ import annotations

from importlib import resources
import json
import re
import unittest

from dendrobium.models import (
    Finding,
    ScanArtifact,
    ScanMetadata,
    TechnicalCWECatalog,
    load_catalog,
    normalize_cwe_id,
)

WSTG_PATTERN = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")
CWE_PATTERN = re.compile(r"^CWE-\d+$")


class TestTechnicalCWECatalog(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()
        mappings_res = resources.files("dendrobium.compliance").joinpath("data/mappings.json")
        self.mappings = json.loads(mappings_res.read_text(encoding="utf-8"))

    def test_catalog_loads_compiled_v2_database(self) -> None:
        self.assertEqual(self.catalog.schema_version, "2.0")
        self.assertEqual(len(self.catalog.native_checks), 15)
        self.assertEqual(len(self.catalog.active_checks), 7)
        self.assertEqual(len(self.catalog.nmap_checks), 3)
        self.assertEqual(len(self.catalog.get_checks_for_mode("baseline")), 15)
        self.assertEqual(len(self.catalog.get_checks_for_mode("full")), 22)
        self.assertGreater(len(self.catalog.zap_rules), 500)
        self.assertGreater(len(self.catalog.all_cwe_ids), 900)

        baseline_wstg = self.catalog.get_wstg_ids_for_mode("baseline")
        full_wstg = self.catalog.get_wstg_ids_for_mode("full")
        self.assertGreater(len(full_wstg), len(baseline_wstg))

    def test_all_curated_checks_match_wstg_v42_and_cwe(self) -> None:
        wstg_tests = self.catalog.wstg_tests
        for chk in self.catalog.all_checks:
            self.assertRegex(chk.wstg_id, WSTG_PATTERN)
            self.assertIn(chk.wstg_id, wstg_tests)
            self.assertRegex(chk.cwe_id, CWE_PATTERN)
            self.assertIsNotNone(self.catalog.get_cwe(chk.cwe_id))
            self.assertTrue(len(chk.title) > 0)
            self.assertTrue(len(chk.default_remediation) > 0)

    def test_create_finding_and_contextual_severity_escalation(self) -> None:
        hsts = self.catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence="Strict-Transport-Security header missing on HTTPS response",
        )
        self.assertEqual(hsts.check_id, "CONF-HSTS")
        self.assertEqual(hsts.wstg_id, "WSTG-CONF-07")
        self.assertEqual(hsts.cwe_id, "CWE-319")
        self.assertEqual(hsts.severity, "medium")

        cors_default = self.catalog.create_finding(
            "CLNT-CORS",
            status="fail",
            evidence="Access-Control-Allow-Origin: *",
        )
        self.assertEqual(cors_default.severity, "medium")

        cors_escalated = self.catalog.create_finding(
            "CLNT-CORS",
            status="fail",
            escalation="wildcard_origin_with_credentials",
            evidence="Access-Control-Allow-Origin: * with Allow-Credentials: true",
        )
        self.assertEqual(cors_escalated.severity, "high")

    def test_zap_plugin_dedup_and_rule_lookup(self) -> None:
        hsts_native = self.catalog.get_by_zap_plugin("10035-1")
        self.assertIsNotNone(hsts_native)
        assert hsts_native is not None
        self.assertEqual(hsts_native.check_id, "CONF-HSTS")

        sqli_rule = self.catalog.get_zap_rule("40018")
        self.assertIsNotNone(sqli_rule)
        assert sqli_rule is not None
        self.assertEqual(sqli_rule.cwe_id, "CWE-89")
        self.assertIn("WSTG-INPV-05", sqli_rule.wstg_ids)
        self.assertTrue(sqli_rule.critical_eligible)

        self.assertEqual(normalize_cwe_id("79"), "CWE-79")
        self.assertEqual(normalize_cwe_id("cwe-089"), "CWE-89")
        self.assertIsNone(normalize_cwe_id("-1"))
        self.assertIsNone(normalize_cwe_id("0"))
        self.assertIsNone(normalize_cwe_id(None))

    def test_zap_severity_critical_promotion_rules(self) -> None:
        # High-confidence SQLi (CWE-89) promotes from High -> critical
        self.assertEqual(
            self.catalog.resolve_zap_severity("High", confidence="High", cwe_id="CWE-89"),
            "critical",
        )
        # Low-confidence SQLi stays high
        self.assertEqual(
            self.catalog.resolve_zap_severity("High", confidence="Low", cwe_id="CWE-89"),
            "high",
        )
        # Reflected XSS (CWE-79) is not RCE/SQLi class, stays high
        self.assertEqual(
            self.catalog.resolve_zap_severity("High", confidence="Confirmed", cwe_id="CWE-79"),
            "high",
        )
        # Info alias maps cleanly
        self.assertEqual(self.catalog.resolve_zap_severity("Info"), "info")

    def test_cwe_parent_hierarchy_wstg_resolution(self) -> None:
        # CWE-89 maps directly to WSTG-INPV-05; child CWE-564 (SQLi: Hibernate) inherits it
        self.assertEqual(self.catalog.resolve_wstg_for_cwe("CWE-89"), "WSTG-INPV-05")
        if self.catalog.get_cwe("CWE-564") is not None:
            self.assertEqual(self.catalog.resolve_wstg_for_cwe("CWE-564"), "WSTG-INPV-05")

    def test_mitre_views_groupings_aliases_and_unified_graph_api(self) -> None:
        # Canonical alias for obsolete grouping CWE-264 -> CWE-284
        self.assertEqual(self.catalog.canonicalize_cwe("264"), "CWE-284")
        self.assertTrue(self.catalog.is_descendant_of("CWE-264", "CWE-284"))

        # Grouping members for CWE-933 (OWASP 2013 A5) and CWE-388 (Errors)
        cwe_933 = self.catalog.get_cwe("CWE-933")
        self.assertIsNotNone(cwe_933)
        assert cwe_933 is not None
        self.assertEqual(cwe_933.kind, "category")
        self.assertIn("CWE-16", cwe_933.members)

        related_388 = self.catalog.iter_related_cwes("CWE-388")
        self.assertTrue(any(rel == "member" for _cid, rel in related_388))

        # MITRE Views ingested from XML: OWASP Top 10 2021 (View 1344) & CWE Top 25 (View 1435)
        cwe_89 = self.catalog.get_cwe("CWE-89")
        self.assertIsNotNone(cwe_89)
        assert cwe_89 is not None
        self.assertIn("A03:2021", cwe_89.owasp_top10_2021)
        self.assertTrue(cwe_89.cwe_top25)
        self.assertGreaterEqual(len(self.catalog.cwe_top25_2025), 20)
        self.assertIn("CWE-79", self.catalog.cwe_top25_2025)

        # Unified ancestor/descendant checks
        self.assertTrue(self.catalog.is_descendant_of("CWE-564", "CWE-89"))
        self.assertTrue(len(self.catalog.iter_ancestors("CWE-564", max_depth=3)) > 0)

    def test_every_curated_check_maps_to_all_three_compliance_frameworks(self) -> None:
        cwe_mappings = self.mappings["cwe_mappings"]
        wstg_mappings = self.mappings.get("wstg_mappings", {})
        overrides = self.mappings["check_overrides"]
        for chk in self.catalog.all_checks:
            cwe_entry = cwe_mappings.get(chk.cwe_id, {})
            wstg_entry = wstg_mappings.get(chk.wstg_id, {})
            chk_extra = overrides.get(chk.check_id, {})
            for fw in ("asvs", "pci_dss", "iso27001"):
                controls = (
                    list(cwe_entry.get(fw, []))
                    + list(wstg_entry.get(fw, []))
                    + list(chk_extra.get(fw, []))
                )
                self.assertTrue(
                    len(controls) > 0,
                    f"{chk.check_id} ({chk.cwe_id}) missing controls for {fw}",
                )

    def test_rejects_undefined_cwe_reference(self) -> None:
        with self.assertRaises(ValueError):
            TechnicalCWECatalog.from_dict(
                {
                    "schema_version": "2.0",
                    "cwe_catalog": {},
                    "native_checks": [
                        {
                            "check_id": "TEST-1",
                            "module": "headers",
                            "wstg_id": "WSTG-CONF-07",
                            "wstg_category": "CONF",
                            "cwe_id": "CWE-999999",
                            "scan_scope": "baseline",
                            "title": "Test",
                            "default_severity": "low",
                            "default_remediation": "Fix",
                        }
                    ],
                }
            )

    def test_scan_artifact_roundtrip_json_dict(self) -> None:
        finding = self.catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence="HSTS header absent",
        )
        artifact = ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id="20261204-005800-a1b2c3",
                target="https://example.com",
                scan_mode="baseline",
                timestamp_utc="2026-12-04T00:58:00Z",
                checks_executed=self.catalog.get_wstg_ids_for_mode("baseline"),
            ),
            findings=[finding],
        )
        serialized = artifact.to_dict()
        restored = ScanArtifact.from_dict(serialized)
        self.assertEqual(restored, artifact)
        self.assertIsInstance(restored.findings[0], Finding)


if __name__ == "__main__":
    unittest.main()
