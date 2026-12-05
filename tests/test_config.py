"""Tests for layered runtime settings resolution (defaults -> file -> env -> CLI)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from dendrobium.cli import main
from dendrobium.config import SettingsError, load_settings


class TestSettingsConfiguration(unittest.TestCase):
    def test_precedence_defaults_then_file_then_env_then_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "custom_settings.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "baseline": {"timeout": 25.0, "min_hsts_max_age": 15768000},
                        "zap": {
                            "base_url": "http://10.0.0.5:8080/",
                            "ascan_timeout": 900.0,
                            "alert_page_size": 250,
                        },
                        "storage": {"scans_dir": "custom_scans"},
                    }
                ),
                encoding="utf-8",
            )

            # File overrides packaged defaults
            from_file = load_settings(cfg_file, env={}, auto_discover=False)
            self.assertEqual(from_file.baseline.timeout, 25.0)
            self.assertEqual(from_file.baseline.min_hsts_max_age, 15768000)
            self.assertEqual(from_file.zap.base_url, "http://10.0.0.5:8080")
            self.assertEqual(from_file.zap.ascan_timeout, 900.0)
            self.assertEqual(from_file.zap.alert_page_size, 250)
            self.assertEqual(from_file.storage.scans_dir, Path("custom_scans"))

            # Environment variables override file values
            from_env = load_settings(
                cfg_file,
                env={
                    "DENDROBIUM_ZAP_URL": "http://10.0.0.9:8090",
                    "DENDROBIUM_ZAP_ASCAN_TIMEOUT": "1200",
                    "DENDROBIUM_BASELINE_TIMEOUT": "15.5",
                },
                auto_discover=False,
            )
            self.assertEqual(from_env.zap.base_url, "http://10.0.0.9:8090")
            self.assertEqual(from_env.zap.ascan_timeout, 1200.0)
            self.assertEqual(from_env.baseline.timeout, 15.5)

            # Explicit CLI arguments override environment variables and file values
            from_cli = load_settings(
                cfg_file,
                zap_url="http://127.0.0.1:9999/",
                zap_api_key="cli-key",
                env={"DENDROBIUM_ZAP_URL": "http://10.0.0.9:8090"},
                auto_discover=False,
            )
            self.assertEqual(from_cli.zap.base_url, "http://127.0.0.1:9999")
            self.assertEqual(from_cli.zap.api_key, "cli-key")

    def test_invalid_or_missing_config_raises_settings_error_and_cli_exit_2(self) -> None:
        with self.assertRaises(SettingsError):
            load_settings(Path("does_not_exist_settings.json"), auto_discover=False)

        with tempfile.TemporaryDirectory() as tmp:
            bad_cfg = Path(tmp) / "bad.json"
            bad_cfg.write_text(json.dumps({"zap": {"spider_timeout": -5}}), encoding="utf-8")
            with self.assertRaises(SettingsError):
                load_settings(bad_cfg, auto_discover=False)

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = main(["--history", "--config", str(bad_cfg)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
