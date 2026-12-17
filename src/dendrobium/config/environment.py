"""OS/Linux distro detection, safe user-local profile storage, and tool checks."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile
from typing import Any, Literal

OSFamily = Literal["linux", "windows", "macos", "other"]
ToolKey = Literal["nmap", "zap"]
BinaryFinder = Callable[[str], str | None]
WhichCallable = Callable[[str], str | None]

SCHEMA_VERSION = "1.0"
ENV_PROFILE_FILENAME = "environment.json"

_APT_DISTROS: frozenset[str] = frozenset(
    {"debian", "ubuntu", "kali", "linuxmint", "pop", "parrot", "raspbian"}
)
_DNF_DISTROS: frozenset[str] = frozenset({"fedora", "rhel", "centos", "rocky", "almalinux", "ol"})
_PACMAN_DISTROS: frozenset[str] = frozenset({"arch", "manjaro", "endeavouros", "cachyos", "garuda"})
_ZYPPER_DISTROS: frozenset[str] = frozenset(
    {"opensuse", "opensuse-tumbleweed", "opensuse-leap", "suse", "sles"}
)
_APK_DISTROS: frozenset[str] = frozenset({"alpine"})


@dataclass(frozen=True)
class EnvironmentProfile:
    """Persisted host OS, Linux distribution, and package-manager profile."""

    os_family: OSFamily
    platform: str
    os_name: str
    linux_distro_id: str = ""
    linux_distro_like: tuple[str, ...] = ()
    linux_version_id: str = ""
    package_manager: str = "manual"
    detected_at_utc: str = ""
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serialize environment profile to a JSON-compatible dict."""
        return {
            "schema_version": self.schema_version,
            "os_family": self.os_family,
            "platform": self.platform,
            "os_name": self.os_name,
            "linux_distro_id": self.linux_distro_id,
            "linux_distro_like": list(self.linux_distro_like),
            "linux_version_id": self.linux_version_id,
            "package_manager": self.package_manager,
            "detected_at_utc": self.detected_at_utc,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EnvironmentProfile:
        """Deserialize and validate an EnvironmentProfile from parsed JSON."""
        os_family = raw.get("os_family")
        if os_family not in ("linux", "windows", "macos", "other"):
            raise ValueError(f"Unsupported os_family: {os_family!r}")
        like_raw = raw.get("linux_distro_like", ())
        if not isinstance(like_raw, list):
            raise ValueError("linux_distro_like must be a list")
        return cls(
            schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
            os_family=os_family,
            platform=str(raw.get("platform", "")),
            os_name=str(raw["os_name"]),
            linux_distro_id=str(raw.get("linux_distro_id", "")),
            linux_distro_like=tuple(str(item) for item in like_raw if str(item).strip()),
            linux_version_id=str(raw.get("linux_version_id", "")),
            package_manager=str(raw.get("package_manager", "manual")),
            detected_at_utc=str(raw.get("detected_at_utc", "")),
        )


@dataclass(frozen=True)
class ToolStatus:
    """Installation status and OS-tailored install command for an external scanner."""

    name: str
    tool_key: ToolKey
    installed: bool
    binary_path: str | None
    install_command: str


@dataclass(frozen=True)
class DependencyReport:
    """Combined host environment profile and Nmap / OWASP ZAP availability report."""

    profile: EnvironmentProfile
    profile_path: Path
    is_first_start: bool
    nmap: ToolStatus
    zap: ToolStatus


def _platform_to_os_family(platform_name: str) -> OSFamily:
    lowered = platform_name.lower()
    if lowered.startswith("linux"):
        return "linux"
    if lowered == "win32":
        return "windows"
    if lowered == "darwin":
        return "macos"
    return "other"


def default_env_profile_path(
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return a safe per-user path for storing environment.json."""
    active_env = env if env is not None else os.environ
    state_override = active_env.get("DENDROBIUM_STATE_DIR", "").strip()
    if state_override:
        return Path(state_override) / ENV_PROFILE_FILENAME

    active_platform = platform_name if platform_name is not None else sys.platform
    if active_platform == "win32":
        local_appdata = active_env.get("LOCALAPPDATA", "").strip()
        base_dir = Path(local_appdata) if local_appdata else Path.home() / "AppData" / "Local"
        return base_dir / "Dendrobium" / ENV_PROFILE_FILENAME

    if active_platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Dendrobium" / ENV_PROFILE_FILENAME

    xdg_state = active_env.get("XDG_STATE_HOME", "").strip()
    state_base = Path(xdg_state) if xdg_state else Path.home() / ".local" / "state"
    return state_base / "dendrobium" / ENV_PROFILE_FILENAME


def parse_os_release(text: str) -> dict[str, str]:
    """Parse /etc/os-release key=value pairs safely."""
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and (
            (val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")
        ):
            quote = val[0]
            val = val[1:-1]
            if quote == '"':
                val = val.replace(r"\"", '"').replace(r"\\", "\\")
        parsed[key] = val
    return parsed


def _read_linux_os_release() -> str:
    for candidate in (Path("/etc/os-release"), Path("/usr/lib/os-release")):
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return ""


def _resolve_linux_package_manager(
    distro_id: str,
    distro_like: tuple[str, ...],
    which_fn: WhichCallable = shutil.which,
) -> str:
    tokens = {tok for tok in (distro_id, *distro_like) if tok}
    if tokens & _APT_DISTROS:
        return "apt"
    if tokens & _DNF_DISTROS:
        if which_fn("dnf") is None and which_fn("yum") is not None:
            return "yum"
        return "dnf"
    if tokens & _PACMAN_DISTROS:
        return "pacman"
    if tokens & _ZYPPER_DISTROS:
        return "zypper"
    if tokens & _APK_DISTROS:
        return "apk"

    for exe, pkg_mgr in (
        ("apt-get", "apt"),
        ("dnf", "dnf"),
        ("yum", "yum"),
        ("pacman", "pacman"),
        ("zypper", "zypper"),
        ("apk", "apk"),
    ):
        if which_fn(exe) is not None:
            return pkg_mgr
    return "manual"


def detect_os_environment(
    *,
    platform_name: str | None = None,
    os_release_text: str | None = None,
    which_fn: WhichCallable = shutil.which,
    now: datetime | None = None,
) -> EnvironmentProfile:
    """Detect host OS family, Linux distribution metadata, and package manager."""
    active_platform = platform_name if platform_name is not None else sys.platform
    os_family = _platform_to_os_family(active_platform)
    ts = (now if now is not None else datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if os_family == "linux":
        raw_release = os_release_text if os_release_text is not None else _read_linux_os_release()
        fields = parse_os_release(raw_release)
        distro_id = fields.get("ID", "").strip().lower()
        distro_like = tuple(tok.lower() for tok in fields.get("ID_LIKE", "").split() if tok.strip())
        version_id = fields.get("VERSION_ID", "").strip()
        pretty = fields.get("PRETTY_NAME", "").strip()
        if not pretty:
            base_name = fields.get("NAME", "Linux").strip() or "Linux"
            pretty = f"{base_name} {version_id}".strip()
        pkg_mgr = _resolve_linux_package_manager(distro_id, distro_like, which_fn=which_fn)
        return EnvironmentProfile(
            os_family="linux",
            platform=active_platform,
            os_name=pretty,
            linux_distro_id=distro_id,
            linux_distro_like=distro_like,
            linux_version_id=version_id,
            package_manager=pkg_mgr,
            detected_at_utc=ts,
        )

    if os_family == "windows":
        release = platform.release().strip()
        os_name = f"Windows {release}" if release else "Windows"
        return EnvironmentProfile(
            os_family="windows",
            platform=active_platform,
            os_name=os_name,
            package_manager="winget",
            detected_at_utc=ts,
        )

    if os_family == "macos":
        mac_ver = platform.mac_ver()[0].strip()
        os_name = f"macOS {mac_ver}" if mac_ver else "macOS"
        return EnvironmentProfile(
            os_family="macos",
            platform=active_platform,
            os_name=os_name,
            package_manager="brew",
            detected_at_utc=ts,
        )

    sys_name = platform.system().strip() or active_platform
    return EnvironmentProfile(
        os_family="other",
        platform=active_platform,
        os_name=sys_name,
        package_manager="manual",
        detected_at_utc=ts,
    )


def save_environment_profile(profile: EnvironmentProfile, path: Path) -> None:
    """Persist EnvironmentProfile atomically with restrictive user permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path.parent, 0o700)

    payload = json.dumps(profile.to_dict(), indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=".env-",
            suffix=".tmp",
            delete=False,
        ) as fh:
            fh.write(payload)
            tmp_path = Path(fh.name)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    finally:
        if tmp_path is not None and tmp_path.exists():
            with contextlib.suppress(OSError):
                tmp_path.unlink()


def load_or_detect_environment(
    profile_path: Path | None = None,
    *,
    refresh: bool = False,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    os_release_text: str | None = None,
    which_fn: WhichCallable = shutil.which,
) -> tuple[EnvironmentProfile, bool]:
    """Load cached host OS profile, or detect and save on first start / OS mismatch."""
    active_platform = platform_name if platform_name is not None else sys.platform
    expected_family = _platform_to_os_family(active_platform)
    target_path = (
        profile_path
        if profile_path is not None
        else default_env_profile_path(platform_name=active_platform, env=env)
    )

    if not refresh and target_path.is_file():
        try:
            raw = json.loads(target_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                loaded = EnvironmentProfile.from_dict(raw)
                if loaded.os_family == expected_family:
                    return loaded, False
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            pass

    profile = detect_os_environment(
        platform_name=active_platform,
        os_release_text=os_release_text,
        which_fn=which_fn,
    )
    with contextlib.suppress(OSError):
        save_environment_profile(profile, target_path)
    return profile, True


def install_command_for(tool: ToolKey, profile: EnvironmentProfile) -> str:
    """Return an OS- and Linux-distro-tailored installation hint for Nmap or OWASP ZAP."""
    pkg = profile.package_manager
    if tool == "nmap":
        commands = {
            "apt": "sudo apt update && sudo apt install -y nmap",
            "dnf": "sudo dnf install -y nmap",
            "yum": "sudo yum install -y nmap",
            "pacman": "sudo pacman -S --needed nmap",
            "zypper": "sudo zypper install -y nmap",
            "apk": "sudo apk add nmap nmap-scripts",
            "winget": "winget install Insecure.Nmap (or download from https://nmap.org/download.html)",
            "brew": "brew install nmap",
        }
        return commands.get(pkg, "Install Nmap from https://nmap.org/download.html")

    if tool == "zap":
        if pkg == "apt":
            if profile.linux_distro_id in {"kali", "parrot"}:
                return "sudo apt update && sudo apt install -y zaproxy"
            return (
                "sudo snap install zaproxy --classic "
                "(or download from https://www.zaproxy.org/download/)"
            )
        if pkg in {"dnf", "yum", "zypper"}:
            return (
                "flatpak install flathub org.zaproxy.ZAP "
                "(or download from https://www.zaproxy.org/download/)"
            )
        if pkg == "pacman":
            return "sudo pacman -S --needed zaproxy"
        if pkg == "apk":
            return (
                "docker run -d -p 8080:8080 ghcr.io/zaproxy/zaproxy:stable "
                "zap.sh -daemon -host 0.0.0.0 -port 8080 "
                "(or download from https://www.zaproxy.org/download/)"
            )
        if pkg == "winget":
            return "winget install OWASP.ZAP (or download from https://www.zaproxy.org/download/)"
        if pkg == "brew":
            return "brew install --cask zap"
        return "Download OWASP ZAP from https://www.zaproxy.org/download/"

    raise ValueError(f"Unsupported tool key: {tool}")


def check_dependencies(
    profile: EnvironmentProfile | None = None,
    *,
    profile_path: Path | None = None,
    refresh: bool = False,
    is_first_start: bool | None = None,
    nmap_binary_path: str = "",
    zap_binary_path: str = "",
    nmap_finder: BinaryFinder | None = None,
    zap_finder: BinaryFinder | None = None,
    env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> DependencyReport:
    """Detect Nmap and OWASP ZAP installations against the resolved host environment."""
    from dendrobium.scanner.nmap.client import find_nmap_binary
    from dendrobium.scanner.zap.daemon import find_zap_binary

    active_platform = platform_name if platform_name is not None else sys.platform
    resolved_path = (
        profile_path
        if profile_path is not None
        else default_env_profile_path(platform_name=active_platform, env=env)
    )
    if profile is not None:
        active_profile = profile
        detected_first_start = bool(is_first_start) if is_first_start is not None else False
    else:
        active_profile, detected_first = load_or_detect_environment(
            resolved_path,
            refresh=refresh,
            platform_name=active_platform,
            env=env,
        )
        detected_first_start = (
            bool(is_first_start) if is_first_start is not None else detected_first
        )

    resolve_nmap = nmap_finder if nmap_finder is not None else find_nmap_binary
    resolve_zap = zap_finder if zap_finder is not None else find_zap_binary

    nmap_bin = resolve_nmap(nmap_binary_path)
    zap_bin = resolve_zap(zap_binary_path)

    return DependencyReport(
        profile=active_profile,
        profile_path=resolved_path,
        is_first_start=detected_first_start,
        nmap=ToolStatus(
            name="Nmap",
            tool_key="nmap",
            installed=nmap_bin is not None,
            binary_path=nmap_bin,
            install_command=install_command_for("nmap", active_profile),
        ),
        zap=ToolStatus(
            name="OWASP ZAP",
            tool_key="zap",
            installed=zap_bin is not None,
            binary_path=zap_bin,
            install_command=install_command_for("zap", active_profile),
        ),
    )
