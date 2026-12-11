"""Tests for layered runtime settings resolution (defaults -> file -> env -> CLI)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

from dendrobium.cli import main
from dendrobium.config import (
    CredentialStoreError,
    SettingsError,
    clear_zap_credentials,
    default_local_zap_config_paths,
    discover_local_zap_config,
    load_settings,
    load_zap_credentials,
    save_zap_credentials,
)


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

    def test_discover_local_zap_config_v214_and_legacy_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v214_xml = Path(tmp) / "config_v214.xml"
            v214_xml.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                "<config>\n"
                "  <api><key>auto-key-8081</key><disablekey>false</disablekey></api>\n"
                "  <network><localServers><mainProxy>"
                "<address>localhost</address><port>8081</port>"
                "</mainProxy></localServers></network>\n"
                "</config>\n",
                encoding="utf-8",
            )
            parsed = discover_local_zap_config(v214_xml)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed.host, "127.0.0.1")
            self.assertEqual(parsed.port, 8081)
            self.assertEqual(parsed.api_key, "auto-key-8081")
            self.assertFalse(parsed.disable_key)

            legacy_xml = Path(tmp) / "config_legacy.xml"
            legacy_xml.write_text(
                "<config>"
                "<api><key>ignored-key</key><disablekey>true</disablekey></api>"
                "<proxy><ip>localhost</ip><port>8090</port></proxy>"
                "</config>",
                encoding="utf-8",
            )
            parsed_legacy = discover_local_zap_config(legacy_xml)
            self.assertIsNotNone(parsed_legacy)
            assert parsed_legacy is not None
            self.assertEqual(parsed_legacy.host, "127.0.0.1")
            self.assertEqual(parsed_legacy.port, 8090)
            self.assertTrue(parsed_legacy.disable_key)

            self.assertIsNone(discover_local_zap_config(Path(tmp) / "missing.xml"))

    def test_load_settings_auto_fills_from_local_zap_config_and_respects_cli_overrides(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zap_xml = Path(tmp) / "config.xml"
            zap_xml.write_text(
                "<config>"
                "<api><key>discovered-api-key</key><disablekey>false</disablekey></api>"
                "<network><localServers><mainProxy>"
                "<address>localhost</address><port>8081</port>"
                "</mainProxy></localServers></network>"
                "</config>",
                encoding="utf-8",
            )
            cfg_file = Path(tmp) / "dendrobium.json"
            cfg_file.write_text(
                json.dumps({"zap": {"local_config_path": str(zap_xml)}}),
                encoding="utf-8",
            )

            auto_loaded = load_settings(cfg_file, env={}, auto_discover=False)
            self.assertEqual(auto_loaded.zap.base_url, "http://127.0.0.1:8081")
            self.assertEqual(auto_loaded.zap.api_key, "discovered-api-key")
            self.assertTrue(auto_loaded.zap.allow_port_fallback)

            explicit_cli = load_settings(
                cfg_file,
                zap_url="http://127.0.0.1:9090",
                zap_api_key="manual-key",
                env={},
                auto_discover=False,
            )
            self.assertEqual(explicit_cli.zap.base_url, "http://127.0.0.1:9090")
            self.assertEqual(explicit_cli.zap.api_key, "manual-key")
            self.assertFalse(explicit_cli.zap.allow_port_fallback)

    def test_save_load_and_clear_zap_credentials_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cred_file = Path(tmp) / "store" / "credentials.json"
            secret_key = "mdtcsa1bdsh42fmn290s3gi3g8"
            saved_path, protection = save_zap_credentials(
                secret_key,
                base_url="http://127.0.0.1:8081/",
                path=cred_file,
            )
            self.assertEqual(saved_path, cred_file)
            raw_text = cred_file.read_text(encoding="utf-8")
            if sys.platform == "win32":
                self.assertEqual(protection, "windows-dpapi")
                self.assertNotIn(secret_key, raw_text)
            else:
                self.assertEqual(protection, "file-permissions")

            loaded = load_zap_credentials(path=cred_file)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.api_key, secret_key)
            self.assertEqual(loaded.base_url, "http://127.0.0.1:8081")
            self.assertEqual(loaded.protection, protection)

            removed_path, removed = clear_zap_credentials(path=cred_file)
            self.assertEqual(removed_path, cred_file)
            self.assertTrue(removed)
            self.assertIsNone(load_zap_credentials(path=cred_file))

            _, removed_again = clear_zap_credentials(path=cred_file)
            self.assertFalse(removed_again)

            with self.assertRaises(CredentialStoreError):
                save_zap_credentials("   ", path=cred_file)

    def test_stored_credentials_precedence_and_port_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zap_xml = Path(tmp) / "config.xml"
            zap_xml.write_text(
                "<config><api><key>xml-key</key><disablekey>false</disablekey></api></config>",
                encoding="utf-8",
            )
            cfg_file = Path(tmp) / "dendrobium.json"
            cfg_file.write_text(
                json.dumps({"zap": {"local_config_path": str(zap_xml)}}),
                encoding="utf-8",
            )
            cred_file = Path(tmp) / "credentials.json"
            save_zap_credentials(
                "stored-secret-key",
                base_url="http://127.0.0.1:8081",
                path=cred_file,
            )

            from_creds = load_settings(
                cfg_file,
                env={},
                auto_discover=False,
                credentials_path=cred_file,
            )
            self.assertEqual(from_creds.zap.api_key, "stored-secret-key")
            self.assertEqual(from_creds.zap.base_url, "http://127.0.0.1:8081")
            self.assertTrue(from_creds.zap.allow_port_fallback)

            from_env = load_settings(
                cfg_file,
                env={"DENDROBIUM_ZAP_API_KEY": "env-key"},
                auto_discover=False,
                credentials_path=cred_file,
            )
            self.assertEqual(from_env.zap.api_key, "env-key")

            from_cli = load_settings(
                cfg_file,
                zap_api_key="cli-override-key",
                env={"DENDROBIUM_ZAP_API_KEY": "env-key"},
                auto_discover=False,
                credentials_path=cred_file,
            )
            self.assertEqual(from_cli.zap.api_key, "cli-override-key")

    def test_default_local_zap_config_paths_win32_includes_appdata_and_userprofile(self) -> None:
        paths = default_local_zap_config_paths(
            env={
                "APPDATA": r"C:\Users\tester\AppData\Roaming",
                "USERPROFILE": r"C:\Users\tester",
            },
            platform="win32",
        )
        self.assertEqual(
            paths,
            (
                Path(r"C:\Users\tester\AppData\Roaming") / "OWASP ZAP" / "config.xml",
                Path(r"C:\Users\tester") / "OWASP ZAP" / "config.xml",
            ),
        )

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

    def test_zap_autostart_settings_defaults_env_and_cli_overrides(self) -> None:
        defaults = load_settings(env={}, auto_discover=False)
        self.assertTrue(defaults.zap.auto_start)
        self.assertEqual(defaults.zap.binary_path, "")
        self.assertEqual(defaults.zap.startup_timeout, 90.0)

        from_env = load_settings(
            env={
                "DENDROBIUM_ZAP_AUTO_START": "false",
                "DENDROBIUM_ZAP_BIN": r"C:\ZAP\zap.bat",
                "DENDROBIUM_ZAP_STARTUP_TIMEOUT": "120",
            },
            auto_discover=False,
        )
        self.assertFalse(from_env.zap.auto_start)
        self.assertEqual(from_env.zap.binary_path, r"C:\ZAP\zap.bat")
        self.assertEqual(from_env.zap.startup_timeout, 120.0)

        from_cli = load_settings(
            zap_auto_start=True,
            zap_binary_path="/opt/zap/zap.sh",
            env={"DENDROBIUM_ZAP_AUTO_START": "false"},
            auto_discover=False,
        )
        self.assertTrue(from_cli.zap.auto_start)
        self.assertEqual(from_cli.zap.binary_path, "/opt/zap/zap.sh")


if __name__ == "__main__":
    unittest.main()
