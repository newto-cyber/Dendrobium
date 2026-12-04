"""Tests for saving, listing, loading, and exporting scan artifacts."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from dendrobium.models import ScanArtifact, ScanMetadata, load_catalog
from dendrobium.reporting.exporter import export_artifact
from dendrobium.storage import ScanNotFoundError, ScanStore


class TestStorageAndExporter(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()

    def _make_artifact(
        self, scan_id: str, timestamp_utc: str, *, fail_hsts: bool = True
    ) -> ScanArtifact:
        finding = self.catalog.create_finding(
            "CONF-HSTS",
            status="fail" if fail_hsts else "pass",
            evidence="HSTS test evidence",
        )
        return ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                target="https://example.com",
                scan_mode="baseline",
                timestamp_utc=timestamp_utc,
                checks_executed=self.catalog.get_wstg_ids_for_mode("baseline"),
            ),
            findings=[finding],
        )

    def test_save_list_and_load_latest_or_by_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp))
            older = self._make_artifact("20261204-010000-111111", "2026-12-04T01:00:00Z")
            newer = self._make_artifact(
                "20261204-020000-222222", "2026-12-04T02:00:00Z", fail_hsts=False
            )
            store.save(older)
            newer_path = store.save(newer)

            summaries = store.list_scans()
            self.assertEqual(len(summaries), 2)
            self.assertEqual(summaries[0].scan_id, "20261204-020000-222222")
            self.assertEqual(summaries[0].fail_count, 0)
            self.assertEqual(summaries[0].pass_count, 1)
            self.assertEqual(summaries[1].scan_id, "20261204-010000-111111")
            self.assertEqual(summaries[1].fail_count, 1)

            loaded_latest = store.load(latest=True)
            self.assertEqual(loaded_latest, newer)

            loaded_by_id = store.load("20261204-010000-111111")
            self.assertEqual(loaded_by_id, older)

            loaded_by_path = store.load(str(newer_path))
            self.assertEqual(loaded_by_path, newer)

    def test_missing_or_empty_store_raises_scan_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp))
            with self.assertRaises(ScanNotFoundError):
                store.load(latest=True)
            with self.assertRaises(ScanNotFoundError):
                store.load("nonexistent-scan-id")

    def test_export_artifact_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._make_artifact("20261204-030000-abcdef", "2026-12-04T03:00:00Z")
            json_out = Path(tmp) / "out" / "report.json"
            md_out = Path(tmp) / "out" / "report.md"

            export_artifact(artifact, json_out)
            export_artifact(artifact, md_out)

            restored = ScanArtifact.from_dict(json.loads(json_out.read_text(encoding="utf-8")))
            self.assertEqual(restored, artifact)

            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("# Dendrobium Scan Report - `20261204-030000-abcdef`", md_text)
            self.assertIn("WSTG-CONF-07", md_text)
            self.assertIn("CWE-319", md_text)


if __name__ == "__main__":
    unittest.main()
