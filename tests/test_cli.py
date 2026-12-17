"""Tests for CLI flag parsing, validation, and execution flows."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dendrobium import __version__
from dendrobium.cli import build_parser, main, validate_args
from dendrobium.models import ScanArtifact, ScanMetadata, load_catalog
from dendrobium.reporting.console import BANNER
from dendrobium.scanner.baseline.probe import ScanConnectionError
from dendrobium.scanner.nmap.client import NmapScannerError
from dendrobium.scanner.zap.client import ZapScannerError
from dendrobium.storage.store import ScanStore


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._state_tmp = tempfile.TemporaryDirectory()
        self._prev_state_dir = os.environ.get("DENDROBIUM_STATE_DIR")
        os.environ["DENDROBIUM_STATE_DIR"] = self._state_tmp.name

    def tearDown(self) -> None:
        if self._prev_state_dir is None:
            os.environ.pop("DENDROBIUM_STATE_DIR", None)
        else:
            os.environ["DENDROBIUM_STATE_DIR"] = self._prev_state_dir
        self._state_tmp.cleanup()

    def _run_cli(self, argv: list[str], *, store: ScanStore | None = None) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv, store=store)
        return code, out.getvalue(), err.getvalue()

    def _sample_artifact(self, scan_id: str = "20261204-005800-a1b2c3") -> ScanArtifact:
        cat = load_catalog()
        finding = cat.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence="Strict-Transport-Security header missing on HTTPS response",
        )
        return ScanArtifact(
            scan_metadata=ScanMetadata(
                scan_id=scan_id,
                target="https://example.com",
                scan_mode="baseline",
                timestamp_utc="2026-12-04T00:58:00Z",
                checks_executed=cat.get_wstg_ids_for_mode("baseline"),
            ),
            findings=[finding],
        )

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

    def test_baseline_execution_saves_artifact_and_exports_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            md_path = Path(tmp) / "out.md"
            sample = self._sample_artifact()
            with patch("dendrobium.cli.run_baseline_scan", return_value=sample):
                code, out, err = self._run_cli(
                    ["-bv", "https://example.com", "-o", str(md_path)],
                    store=store,
                )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("Scan Summary (20261204-005800-a1b2c3)", out)
            self.assertIn("CONF-HSTS", out)
            self.assertTrue(md_path.is_file())
            self.assertEqual(len(store.list_scans()), 1)

    def test_baseline_connection_error_returns_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            with patch(
                "dendrobium.cli.run_baseline_scan",
                side_effect=ScanConnectionError("DNS lookup failed"),
            ):
                code, _, err = self._run_cli(["-b", "https://example.com"], store=store)
            self.assertEqual(code, 1)
            self.assertIn("DNS lookup failed", err)

    def test_full_scan_execution_and_zap_error_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            json_out = Path(tmp) / "full.json"
            sample = self._sample_artifact("20261205-131500-full01")
            with patch("dendrobium.cli.run_full_scan", return_value=sample):
                code, out, err = self._run_cli(
                    [
                        "-fcv",
                        "https://example.com",
                        "--zap-url",
                        "http://127.0.0.1:8090",
                        "--zap-api-key",
                        "secret",
                        "-o",
                        str(json_out),
                    ],
                    store=store,
                )
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("Compliance Readiness Report", out)
            self.assertTrue(json_out.is_file())

            with patch(
                "dendrobium.cli.run_full_scan",
                side_effect=ZapScannerError("Unable to reach OWASP ZAP daemon"),
            ):
                code_err, _, err_zap = self._run_cli(["-f", "https://example.com"], store=store)
            self.assertEqual(code_err, 1)
            self.assertIn("Unable to reach OWASP ZAP daemon", err_zap)

    def test_rejects_zap_flags_without_full_mode_or_bad_zap_url(self) -> None:
        code_no_f, _, err_no_f = self._run_cli(
            ["-b", "https://example.com", "--zap-url", "http://127.0.0.1:8080"]
        )
        self.assertEqual(code_no_f, 2)
        self.assertIn("only be used with --full (-f)", err_no_f)

        code_bad_url, _, err_bad_url = self._run_cli(
            ["-f", "https://example.com", "--zap-url", "localhost:8080"]
        )
        self.assertEqual(code_bad_url, 2)
        self.assertIn("Invalid --zap-url", err_bad_url)

    def test_standalone_compliance_latest_loads_saved_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            store.save(self._sample_artifact())
            code, out, err = self._run_cli(["-cv", "--latest"], store=store)
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertIn("most recent saved scan (--latest)", out)
            self.assertIn("Loaded scan '20261204-005800-a1b2c3'", out)

    def test_standalone_compliance_missing_scan_returns_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            code, _, err = self._run_cli(["-c", "--latest"], store=store)
            self.assertEqual(code, 1)
            self.assertIn("No saved scans found", err)

    def test_history_mode_empty_and_populated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            code_empty, out_empty, _ = self._run_cli(["--history"], store=store)
            self.assertEqual(code_empty, 0)
            self.assertIn("No saved scans found", out_empty)

            store.save(self._sample_artifact())
            code_pop, out_pop, _ = self._run_cli(["--history"], store=store)
            self.assertEqual(code_pop, 0)
            self.assertIn("20261204-005800-a1b2c3", out_pop)
            self.assertIn("https://example.com", out_pop)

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

    def test_nmap_and_no_nmap_cli_validation_and_error_handling(self) -> None:
        parser = build_parser()
        cfg_nmap = validate_args(parser.parse_args(["-b", "https://example.com", "--nmap"]))
        self.assertEqual(cfg_nmap.nmap_mode, "always")

        cfg_no_nmap = validate_args(parser.parse_args(["-f", "https://example.com", "--no-nmap"]))
        self.assertEqual(cfg_no_nmap.nmap_mode, "never")

        code_both, _, err_both = self._run_cli(["-b", "https://example.com", "--nmap", "--no-nmap"])
        self.assertEqual(code_both, 2)
        self.assertIn("Cannot combine --nmap and --no-nmap", err_both)

        code_alone, _, err_alone = self._run_cli(["-c", "--latest", "--nmap"])
        self.assertEqual(code_alone, 2)
        self.assertIn("can only be used with --baseline (-b) or --full (-f)", err_alone)

        with tempfile.TemporaryDirectory() as tmp:
            store = ScanStore(Path(tmp) / "scans")
            with patch(
                "dendrobium.cli.run_baseline_scan",
                side_effect=NmapScannerError("Nmap executable not found on PATH"),
            ):
                code_err, _, err_msg = self._run_cli(
                    ["-b", "https://example.com", "--nmap"],
                    store=store,
                )
            self.assertEqual(code_err, 1)
            self.assertIn("Nmap executable not found on PATH", err_msg)

    def test_nmap_option_flags_validation_and_rejections(self) -> None:
        parser = build_parser()
        cfg = validate_args(
            parser.parse_args(
                [
                    "-b",
                    "https://example.com",
                    "--nmap",
                    "--nmap-bin",
                    r"C:\Program Files (x86)\Nmap\nmap.exe",
                    "--nmap-timeout",
                    "45.5",
                    "--nmap-scripts",
                    "ssl-enum-ciphers, http-methods, ssl-enum-ciphers",
                    "--no-nmap-port-check",
                ]
            )
        )
        self.assertEqual(cfg.nmap_mode, "always")
        self.assertEqual(cfg.nmap_bin, r"C:\Program Files (x86)\Nmap\nmap.exe")
        self.assertEqual(cfg.nmap_timeout, 45.5)
        self.assertEqual(cfg.nmap_scripts, ("ssl-enum-ciphers", "http-methods"))
        self.assertFalse(cfg.nmap_check_http_port)

        code_conflict, _, err_conflict = self._run_cli(
            ["-b", "https://example.com", "--no-nmap", "--nmap-timeout", "30"]
        )
        self.assertEqual(code_conflict, 2)
        self.assertIn("Cannot combine --no-nmap", err_conflict)

        code_standalone, _, err_standalone = self._run_cli(["-c", "--latest", "--nmap-bin", "nmap"])
        self.assertEqual(code_standalone, 2)
        self.assertIn("can only be used with --baseline (-b) or --full (-f)", err_standalone)

        code_bad_timeout, _, err_bad_timeout = self._run_cli(
            ["-b", "https://example.com", "--nmap-timeout", "-10"]
        )
        self.assertEqual(code_bad_timeout, 2)
        self.assertIn("Invalid --nmap-timeout", err_bad_timeout)

        code_bad_script, _, err_bad_script = self._run_cli(
            ["-b", "https://example.com", "--nmap-scripts", "ssl-cert,bad script!"]
        )
        self.assertEqual(code_bad_script, 2)
        self.assertIn("Invalid Nmap script name", err_bad_script)

    def test_zap_bin_cli_flag_validation(self) -> None:
        parser = build_parser()
        cfg = validate_args(
            parser.parse_args(
                [
                    "-f",
                    "https://example.com",
                    "--zap-bin",
                    r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
                ]
            )
        )
        self.assertEqual(cfg.zap_bin, r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat")

        code_base, _, err_base = self._run_cli(
            ["-b", "https://example.com", "--zap-bin", "zap.bat"]
        )
        self.assertEqual(code_base, 2)
        self.assertIn("only be used with --full (-f)", err_base)

        code_conflict, _, err_conflict = self._run_cli(
            [
                "-f",
                "https://example.com",
                "--zap-bin",
                "zap.bat",
                "--zap-url",
                "http://127.0.0.1:8080",
            ]
        )
        self.assertEqual(code_conflict, 2)
        self.assertIn("Cannot combine --zap-bin", err_conflict)

        code_hist, _, err_hist = self._run_cli(["--history", "--zap-bin", "zap.bat"])
        self.assertEqual(code_hist, 2)
        self.assertIn("--history cannot be combined", err_hist)

    def test_first_start_persistence_and_check_env_mode(self) -> None:
        state_file = Path(self._state_tmp.name) / "environment.json"
        self.assertFalse(state_file.exists())

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("dendrobium.scanner.nmap.client.find_nmap_binary", return_value="C:\\nmap.exe"),
            patch("dendrobium.scanner.zap.daemon.find_zap_binary", return_value=None),
        ):
            store = ScanStore(Path(tmp) / "scans")
            # First run triggers first-start detection, checks tools, and saves environment.json
            code1, out1, err1 = self._run_cli(["--history"], store=store)
            self.assertEqual(code1, 0)
            self.assertEqual(err1, "")
            self.assertIn("First-Start Environment Check", out1)
            self.assertIn("OWASP ZAP", out1)
            self.assertIn("MISSING", out1)
            self.assertTrue(state_file.is_file())
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema_version"], "1.0")

            # Second run reuses saved environment.json silently without repeating first-start notice
            code2, out2, err2 = self._run_cli(["--history"], store=store)
            self.assertEqual(code2, 0)
            self.assertEqual(err2, "")
            self.assertNotIn("First-Start Environment Check", out2)

            # --check-env explicitly refreshes and prints environment + tool statuses
            code3, out3, err3 = self._run_cli(["--check-env", "-v"], store=store)
            self.assertEqual(code3, 0)
            self.assertEqual(err3, "")
            self.assertIn("First-Start Environment Check", out3)
            self.assertIn("C:\\nmap.exe", out3)
            self.assertIn("Install    :", out3)

        code_bad, _, err_bad = self._run_cli(["--check-env", "--history"])
        self.assertEqual(code_bad, 2)
        self.assertIn("cannot be combined", err_bad)


if __name__ == "__main__":
    unittest.main()
