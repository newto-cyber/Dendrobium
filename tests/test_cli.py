"""Tests for CLI flag parsing, validation, and execution flows."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import unittest

from dendrobium import __version__
from dendrobium.cli import build_parser, main, validate_args
from dendrobium.reporting.console import BANNER


class TestCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_no_args_prints_banner_and_help(self) -> None:
        code, out, err = self._run_cli([])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn(BANNER, out)
        self.assertIn("usage: dendrobium", out)

    def test_version_flag(self) -> None:
        code, out, err = self._run_cli(["-V"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn(BANNER, out)
        self.assertIn(f"dendrobium {__version__}", out)

    def test_baseline_scan_only(self) -> None:
        parser = build_parser()
        cfg = validate_args(parser.parse_args(["-b", "https://example.com"]))
        self.assertEqual(cfg.mode, "baseline")
        self.assertEqual(cfg.target_url, "https://example.com")
        self.assertFalse(cfg.run_compliance)
        self.assertFalse(cfg.verbose)

    def test_combined_baseline_verbose_compliance(self) -> None:
        parser = build_parser()
        cfg = validate_args(parser.parse_args(["-bcv", "https://example.com"]))
        self.assertEqual(cfg.mode, "baseline")
        self.assertTrue(cfg.run_compliance)
        self.assertTrue(cfg.verbose)
        self.assertEqual(cfg.framework, "all")

    def test_combined_full_compliance_verbose_with_framework_and_output(self) -> None:
        parser = build_parser()
        cfg = validate_args(
            parser.parse_args(
                [
                    "-fcv",
                    "https://example.com",
                    "--framework",
                    "pci-dss",
                    "-o",
                    "report.md",
                ]
            )
        )
        self.assertEqual(cfg.mode, "full")
        self.assertEqual(cfg.target_url, "https://example.com")
        self.assertTrue(cfg.run_compliance)
        self.assertTrue(cfg.verbose)
        self.assertEqual(cfg.framework, "pci-dss")
        self.assertEqual(cfg.output_path, Path("report.md"))

    def test_standalone_compliance_by_scan_id(self) -> None:
        parser = build_parser()
        cfg = validate_args(
            parser.parse_args(["-cv", "20261204-005800-a1b2c3", "--framework", "asvs"])
        )
        self.assertEqual(cfg.mode, "compliance")
        self.assertEqual(cfg.scan_reference, "20261204-005800-a1b2c3")
        self.assertFalse(cfg.use_latest)
        self.assertTrue(cfg.run_compliance)
        self.assertTrue(cfg.verbose)
        self.assertEqual(cfg.framework, "asvs")

    def test_standalone_compliance_latest(self) -> None:
        code, out, err = self._run_cli(["-c", "--latest"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("most recent saved scan (--latest)", out)

    def test_history_mode(self) -> None:
        code, out, err = self._run_cli(["--history"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("Listing saved scans", out)

    def test_rejects_baseline_and_full_combined(self) -> None:
        code, _, err = self._run_cli(["-bf", "https://example.com"])
        self.assertEqual(code, 2)
        self.assertIn("Cannot combine --baseline (-b) and --full (-f)", err)

    def test_rejects_missing_or_invalid_url_for_scan(self) -> None:
        code_missing, _, err_missing = self._run_cli(["-b"])
        self.assertEqual(code_missing, 2)
        self.assertIn("requires a target URL", err_missing)

        code_bad, _, err_bad = self._run_cli(["-b", "example.com"])
        self.assertEqual(code_bad, 2)
        self.assertIn("must start with http:// or https://", err_bad)

    def test_rejects_framework_without_compliance(self) -> None:
        code, _, err = self._run_cli(["-b", "https://example.com", "--framework", "iso27001"])
        self.assertEqual(code, 2)
        self.assertIn("--framework requires --compliance (-c)", err)

    def test_rejects_latest_with_scan_mode(self) -> None:
        code, _, err = self._run_cli(["-bc", "https://example.com", "--latest"])
        self.assertEqual(code, 2)
        self.assertIn("--latest can only be used with standalone --compliance", err)

    def test_rejects_invalid_standalone_compliance_combinations(self) -> None:
        code_none, _, err_none = self._run_cli(["-c"])
        self.assertEqual(code_none, 2)
        self.assertIn("requires a saved <scan_id> or --latest", err_none)

        code_both, _, err_both = self._run_cli(["-c", "scan-123", "--latest"])
        self.assertEqual(code_both, 2)
        self.assertIn("not both", err_both)

    def test_rejects_history_combined_with_other_flags(self) -> None:
        code, _, err = self._run_cli(["--history", "-b", "https://example.com"])
        self.assertEqual(code, 2)
        self.assertIn("--history cannot be combined", err)

    def test_rejects_unsupported_output_extension(self) -> None:
        code, _, err = self._run_cli(["-b", "https://example.com", "-o", "report.txt"])
        self.assertEqual(code, 2)
        self.assertIn("must use a .json, .md, or .markdown extension", err)

    def test_rejects_verbose_only_without_action(self) -> None:
        code, _, err = self._run_cli(["-v"])
        self.assertEqual(code, 2)
        self.assertIn("No action specified", err)


if __name__ == "__main__":
    unittest.main()
