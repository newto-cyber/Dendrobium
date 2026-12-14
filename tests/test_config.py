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

    def test_nmap_settings_defaults_env_and_cli_overrides(self) -> None:
        defaults = load_settings(env={}, auto_discover=False)
        self.assertEqual(defaults.nmap.mode, "auto")
        self.assertEqual(defaults.nmap.timeout, 90.0)
        self.assertIn("ssl-enum-ciphers", defaults.nmap.scripts)
        self.assertTrue(defaults.nmap.check_exposed_http_port)

        from_env = load_settings(
            env={
                "DENDROBIUM_NMAP_MODE": "always",
                "DENDROBIUM_NMAP_BIN": "/opt/bin/nmap",
                "DENDROBIUM_NMAP_TIMEOUT": "45",
                "DENDROBIUM_NMAP_SCRIPTS": "ssl-enum-ciphers, http-methods",
                "DENDROBIUM_NMAP_CHECK_HTTP_PORT": "false",
            },
            auto_discover=False,
        )
        self.assertEqual(from_env.nmap.mode, "always")
        self.assertEqual(from_env.nmap.binary_path, "/opt/bin/nmap")
        self.assertEqual(from_env.nmap.timeout, 45.0)
        self.assertEqual(from_env.nmap.scripts, ("ssl-enum-ciphers", "http-methods"))
        self.assertFalse(from_env.nmap.check_exposed_http_port)

        from_cli = load_settings(
            nmap_mode="never",
            nmap_binary_path=r"C:\Tools\nmap.exe",
            nmap_timeout=120.0,
            nmap_scripts=("ssl-cert", "http-methods"),
            nmap_check_exposed_http_port=True,
            env={
                "DENDROBIUM_NMAP_MODE": "always",
                "DENDROBIUM_NMAP_CHECK_HTTP_PORT": "false",
            },
            auto_discover=False,
        )
        self.assertEqual(from_cli.nmap.mode, "never")
        self.assertEqual(from_cli.nmap.binary_path, r"C:\Tools\nmap.exe")
        self.assertEqual(from_cli.nmap.timeout, 120.0)
        self.assertEqual(from_cli.nmap.scripts, ("ssl-cert", "http-methods"))
        self.assertTrue(from_cli.nmap.check_exposed_http_port)

        with self.assertRaises(SettingsError):
            load_settings(env={"DENDROBIUM_NMAP_SCRIPTS": "bad script;rm"}, auto_discover=False)

    def test_zap_settings_defaults_env_and_cli_overrides(self) -> None:
        defaults = load_settings(env={}, auto_discover=False)
        self.assertEqual(defaults.zap.base_url, "")
        self.assertEqual(defaults.zap.binary_path, "")
        self.assertEqual(defaults.zap.startup_timeout, 90.0)

        from_env = load_settings(
            env={
                "DENDROBIUM_ZAP_URL": "http://127.0.0.1:8090/",
                "DENDROBIUM_ZAP_BIN": r"C:\ZAP\zap.bat",
                "DENDROBIUM_ZAP_STARTUP_TIMEOUT": "120",
            },
            auto_discover=False,
        )
        self.assertEqual(from_env.zap.base_url, "http://127.0.0.1:8090")
        self.assertEqual(from_env.zap.binary_path, r"C:\ZAP\zap.bat")
        self.assertEqual(from_env.zap.startup_timeout, 120.0)

        from_cli = load_settings(
            zap_url="http://127.0.0.1:9999",
            zap_binary_path="/opt/zap/zap.sh",
            env={"DENDROBIUM_ZAP_URL": "http://127.0.0.1:8090"},
            auto_discover=False,
        )
        self.assertEqual(from_cli.zap.base_url, "http://127.0.0.1:9999")
        self.assertEqual(from_cli.zap.binary_path, "/opt/zap/zap.sh")


if __name__ == "__main__":
    unittest.main()
