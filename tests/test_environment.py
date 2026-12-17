"""Tests for first-start OS/Linux distro detection and Nmap/OWASP ZAP checks."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from dendrobium.config.environment import (
    EnvironmentProfile,
    check_dependencies,
    default_env_profile_path,
    detect_os_environment,
    install_command_for,
    load_or_detect_environment,
    parse_os_release,
)


class TestEnvironmentDetection(unittest.TestCase):
    def test_parse_os_release_and_linux_distros_install_commands(self) -> None:
        samples = [
            (
                'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n',
                "ubuntu",
                "apt",
                "sudo apt update && sudo apt install -y nmap",
                "sudo snap install zaproxy",
            ),
            (
                'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n',
                "debian",
                "apt",
                "sudo apt update && sudo apt install -y nmap",
                "sudo snap install zaproxy",
            ),
            (
                'PRETTY_NAME="Kali GNU/Linux Rolling"\nID=kali\nID_LIKE=debian\nVERSION_ID="2025.1"\n',
                "kali",
                "apt",
                "sudo apt update && sudo apt install -y nmap",
                "sudo apt update && sudo apt install -y zaproxy",
            ),
            (
                'NAME="Fedora Linux"\nVERSION_ID=41\nID=fedora\nPRETTY_NAME="Fedora Linux 41"\n',
                "fedora",
                "dnf",
                "sudo dnf install -y nmap",
                "flatpak install flathub org.zaproxy.ZAP",
            ),
            (
                'NAME="Arch Linux"\nID=arch\nPRETTY_NAME="Arch Linux"\n',
                "arch",
                "pacman",
                "sudo pacman -S --needed nmap",
                "sudo pacman -S --needed zaproxy",
            ),
            (
                'NAME="openSUSE Tumbleweed"\nID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\nPRETTY_NAME="openSUSE Tumbleweed"\n',
                "opensuse-tumbleweed",
                "zypper",
                "sudo zypper install -y nmap",
                "flatpak install flathub org.zaproxy.ZAP",
            ),
            (
                'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux v3.20"\n',
                "alpine",
                "apk",
                "sudo apk add nmap nmap-scripts",
                "docker run",
            ),
        ]

        for os_rel, exp_id, exp_pkg, exp_nmap, exp_zap in samples:
            parsed = parse_os_release(os_rel)
            self.assertEqual(parsed["ID"], exp_id)
            profile = detect_os_environment(
                platform_name="linux",
                os_release_text=os_rel,
                which_fn=lambda _exe: None,
            )
            self.assertEqual(profile.os_family, "linux")
            self.assertEqual(profile.linux_distro_id, exp_id)
            self.assertEqual(profile.package_manager, exp_pkg)
            self.assertEqual(install_command_for("nmap", profile), exp_nmap)
            self.assertIn(exp_zap, install_command_for("zap", profile))

    def test_windows_and_macos_detection_and_default_paths(self) -> None:
        win_profile = detect_os_environment(platform_name="win32")
        self.assertEqual(win_profile.os_family, "windows")
        self.assertEqual(win_profile.package_manager, "winget")
        self.assertIn("winget install Insecure.Nmap", install_command_for("nmap", win_profile))
        self.assertIn("winget install OWASP.ZAP", install_command_for("zap", win_profile))

        mac_profile = detect_os_environment(platform_name="darwin")
        self.assertEqual(mac_profile.os_family, "macos")
        self.assertEqual(mac_profile.package_manager, "brew")
        self.assertEqual(install_command_for("nmap", mac_profile), "brew install nmap")
        self.assertEqual(install_command_for("zap", mac_profile), "brew install --cask zap")

        self.assertEqual(
            default_env_profile_path(
                platform_name="win32",
                env={"LOCALAPPDATA": r"C:\Users\alice\AppData\Local"},
            ),
            Path(r"C:\Users\alice\AppData\Local") / "Dendrobium" / "environment.json",
        )
        self.assertEqual(
            default_env_profile_path(
                platform_name="linux",
                env={"XDG_STATE_HOME": "/home/alice/.state"},
            ),
            Path("/home/alice/.state/dendrobium/environment.json"),
        )
        self.assertEqual(
            default_env_profile_path(env={"DENDROBIUM_STATE_DIR": "/var/lib/dendrobium-state"}),
            Path("/var/lib/dendrobium-state/environment.json"),
        )

    def test_first_start_persistence_reuse_mismatch_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile_path = Path(tmp) / "state" / "environment.json"
            first, is_first = load_or_detect_environment(
                profile_path,
                platform_name="linux",
                os_release_text='ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"\n',
            )
            self.assertTrue(is_first)
            self.assertTrue(profile_path.is_file())
            self.assertEqual(first.linux_distro_id, "ubuntu")

            # Subsequent call loads saved profile without re-detecting
            second, is_second_first = load_or_detect_environment(
                profile_path,
                platform_name="linux",
                os_release_text='ID=fedora\nVERSION_ID="41"\nPRETTY_NAME="Fedora 41"\n',
            )
            self.assertFalse(is_second_first)
            self.assertEqual(second.linux_distro_id, "ubuntu")

            # refresh=True forces re-detection and overwrites file
            refreshed, refresh_flag = load_or_detect_environment(
                profile_path,
                refresh=True,
                platform_name="linux",
                os_release_text='ID=fedora\nVERSION_ID="41"\nPRETTY_NAME="Fedora 41"\n',
            )
            self.assertTrue(refresh_flag)
            self.assertEqual(refreshed.linux_distro_id, "fedora")

            # OS family mismatch re-detects cleanly
            win_reloaded, mismatch_flag = load_or_detect_environment(
                profile_path,
                platform_name="win32",
            )
            self.assertTrue(mismatch_flag)
            self.assertEqual(win_reloaded.os_family, "windows")

            # Corrupted JSON recovers without crashing
            profile_path.write_text("{corrupt json", encoding="utf-8")
            recovered, recovered_flag = load_or_detect_environment(
                profile_path,
                platform_name="linux",
                os_release_text='ID=debian\nVERSION_ID="12"\n',
            )
            self.assertTrue(recovered_flag)
            self.assertEqual(recovered.linux_distro_id, "debian")
            persisted = json.loads(profile_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["package_manager"], "apt")

    def test_check_dependencies_reports_installed_and_missing_tools(self) -> None:
        prof = EnvironmentProfile(
            os_family="linux",
            platform="linux",
            os_name="Ubuntu 24.04",
            linux_distro_id="ubuntu",
            linux_distro_like=("debian",),
            linux_version_id="24.04",
            package_manager="apt",
        )
        with tempfile.TemporaryDirectory() as tmp:
            report = check_dependencies(
                profile=prof,
                profile_path=Path(tmp) / "environment.json",
                nmap_finder=lambda _p: "/usr/bin/nmap",
                zap_finder=lambda _p: None,
            )
        self.assertTrue(report.nmap.installed)
        self.assertEqual(report.nmap.binary_path, "/usr/bin/nmap")
        self.assertFalse(report.zap.installed)
        self.assertIsNone(report.zap.binary_path)
        self.assertIn("zaproxy", report.zap.install_command)


if __name__ == "__main__":
    unittest.main()
