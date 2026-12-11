"""Centralized runtime settings loader (defaults -> file -> local ZAP -> stored -> env -> CLI)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Literal
from xml.etree import ElementTree

from dendrobium.config.credentials import CredentialStoreError, load_zap_credentials

DEFAULT_PROJECT_CONFIG_FILENAME = "dendrobium.json"
NmapMode = Literal["auto", "always", "never"]
_VALID_NMAP_MODES: tuple[NmapMode, ...] = ("auto", "always", "never")
_NMAP_SCRIPT_RE = re.compile(r"^[+]?[A-Za-z0-9._-]+$")


class SettingsError(Exception):
    """Raised when a settings file or environment variable contains invalid values."""


@dataclass(frozen=True)
class LocalZapConfig:
    """Connection parameters discovered from a local OWASP ZAP config.xml file."""

    host: str
    port: int | None
    api_key: str
    disable_key: bool
    source_path: Path


@dataclass(frozen=True)
class BaselineSettings:
    """Configurable parameters for passive baseline WSTG checks."""

    timeout: float
    legacy_tls_probe_timeout: float
    max_redirects: int
    cors_probe_origin: str
    min_hsts_max_age: int


@dataclass(frozen=True)
class ZapSettings:
    """Configurable connection, timeout, and pagination settings for OWASP ZAP."""

    base_url: str
    api_key: str
    request_timeout: float
    spider_timeout: float
    pscan_timeout: float
    ascan_timeout: float
    poll_interval: float
    spider_max_children: int
    alert_page_size: int
    auto_discover_local: bool = True
    fallback_ports: tuple[int, ...] = (8080, 8081, 8090)
    probe_timeout: float = 2.0
    allow_port_fallback: bool = True
    auto_start: bool = True
    binary_path: str = ""
    startup_timeout: float = 90.0


@dataclass(frozen=True)
class NmapSettings:
    """Configurable Nmap Layer 4 and NSE TLS/HTTP settings."""

    mode: NmapMode
    binary_path: str
    timeout: float
    scripts: tuple[str, ...]
    check_exposed_http_port: bool


@dataclass(frozen=True)
class StorageSettings:
    """Configurable local persistence settings."""

    scans_dir: Path


@dataclass(frozen=True)
class DendrobiumSettings:
    """Top-level resolved runtime configuration for Dendrobium."""

    baseline: BaselineSettings
    zap: ZapSettings
    nmap: NmapSettings
    storage: StorageSettings


def default_local_zap_config_paths(
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> tuple[Path, ...]:
    """Return candidate platform-specific paths to OWASP ZAP's config.xml."""
    active_env = env if env is not None else os.environ
    active_platform = platform if platform is not None else sys.platform
    if active_platform == "win32":
        candidates: list[Path] = []
        appdata = active_env.get("APPDATA", "").strip()
        roaming_base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        candidates.append(roaming_base / "OWASP ZAP" / "config.xml")

        userprofile = active_env.get("USERPROFILE", "").strip()
        home_base = Path(userprofile) if userprofile else Path.home()
        home_candidate = home_base / "OWASP ZAP" / "config.xml"
        if home_candidate not in candidates:
            candidates.append(home_candidate)
        return tuple(candidates)
    if active_platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "ZAP" / "config.xml",)
    return (Path.home() / ".ZAP" / "config.xml",)


def default_local_zap_config_path(
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Path:
    """Return the primary platform-specific default path to OWASP ZAP's config.xml."""
    return default_local_zap_config_paths(env, platform)[0]


def _xml_text(root: ElementTree.Element, xpath: str) -> str:
    elem = root.find(xpath)
    if elem is None or elem.text is None:
        return ""
    return elem.text.strip()


def _normalize_local_host(raw_host: str) -> str:
    cleaned = raw_host.strip()
    if not cleaned or cleaned.lower() in {"localhost", "0.0.0.0", "::", "[::]"}:
        return "127.0.0.1"
    return cleaned


def _parse_port(raw_port: str) -> int | None:
    if not raw_port or not raw_port.isdigit():
        return None
    port = int(raw_port)
    return port if 1 <= port <= 65535 else None


def discover_local_zap_config(
    config_xml_path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> LocalZapConfig | None:
    """Parse local OWASP ZAP config.xml if present; return None when missing or unreadable."""
    candidates = (
        (config_xml_path,) if config_xml_path is not None else default_local_zap_config_paths(env)
    )
    target_path = next((candidate for candidate in candidates if candidate.is_file()), None)
    if target_path is None:
        return None

    try:
        tree = ElementTree.parse(target_path)
    except (OSError, ElementTree.ParseError):
        return None

    root = tree.getroot()
    api_key = _xml_text(root, "./api/key")
    disable_key = _xml_text(root, "./api/disablekey").lower() == "true"

    port = _parse_port(_xml_text(root, "./network/localServers/mainProxy/port"))
    if port is None:
        port = _parse_port(_xml_text(root, "./proxy/port"))

    raw_host = _xml_text(root, "./network/localServers/mainProxy/address")
    if not raw_host:
        raw_host = _xml_text(root, "./proxy/ip")
    host = _normalize_local_host(raw_host)

    return LocalZapConfig(
        host=host,
        port=port,
        api_key=api_key,
        disable_key=disable_key,
        source_path=target_path,
    )


def _load_packaged_defaults() -> dict[str, Any]:
    res = resources.files("dendrobium.config").joinpath("default_settings.json")
    return json.loads(res.read_text(encoding="utf-8"))


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, Mapping) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def _parse_positive_float(raw: Any, field_name: str, *, allow_zero: bool = False) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"Setting '{field_name}' must be a number, got {raw!r}") from exc
    if allow_zero and value < 0:
        raise SettingsError(f"Setting '{field_name}' must be >= 0, got {value}")
    if not allow_zero and value <= 0:
        raise SettingsError(f"Setting '{field_name}' must be > 0, got {value}")
    return value


def _parse_positive_int(raw: Any, field_name: str, *, allow_zero: bool = False) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise SettingsError(f"Setting '{field_name}' must be an integer, got {raw!r}") from exc
    if allow_zero and value < 0:
        raise SettingsError(f"Setting '{field_name}' must be >= 0, got {value}")
    if not allow_zero and value <= 0:
        raise SettingsError(f"Setting '{field_name}' must be > 0, got {value}")
    return value


def _parse_bool(raw: Any, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        lowered = raw.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    raise SettingsError(f"Setting '{field_name}' must be a boolean, got {raw!r}")


def _parse_fallback_ports(raw: Any, field_name: str) -> tuple[int, ...]:
    if not isinstance(raw, list):
        raise SettingsError(f"Setting '{field_name}' must be a list of ports, got {raw!r}")
    ports: list[int] = []
    for item in raw:
        try:
            port = int(item)
        except (TypeError, ValueError) as exc:
            raise SettingsError(f"Setting '{field_name}' contains invalid port {item!r}") from exc
        if not (1 <= port <= 65535):
            raise SettingsError(
                f"Setting '{field_name}' port must be between 1 and 65535, got {port}"
            )
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def _parse_nmap_mode(raw: Any, field_name: str) -> NmapMode:
    val = str(raw).strip().lower()
    if val not in _VALID_NMAP_MODES:
        raise SettingsError(
            f"Setting '{field_name}' must be one of {', '.join(_VALID_NMAP_MODES)}, got {raw!r}"
        )
    return val  # type: ignore[return-value]


def _parse_nmap_scripts(raw: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        items: Sequence[Any] = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = raw
    else:
        raise SettingsError(f"Setting '{field_name}' must be a list of script names, got {raw!r}")

    if not items:
        raise SettingsError(f"Setting '{field_name}' must contain at least one script name")

    scripts: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise SettingsError(f"Setting '{field_name}' contains invalid script {item!r}")
        cleaned = item.strip()
        if not cleaned or not _NMAP_SCRIPT_RE.match(cleaned):
            raise SettingsError(f"Setting '{field_name}' contains invalid script {item!r}")
        if cleaned not in scripts:
            scripts.append(cleaned)
    return tuple(scripts)


def load_settings(
    config_path: Path | None = None,
    *,
    zap_url: str | None = None,
    zap_api_key: str | None = None,
    zap_auto_start: bool | None = None,
    zap_binary_path: str | None = None,
    nmap_mode: NmapMode | None = None,
    nmap_binary_path: str | None = None,
    nmap_timeout: float | None = None,
    nmap_scripts: Sequence[str] | None = None,
    nmap_check_exposed_http_port: bool | None = None,
    env: Mapping[str, str] | None = None,
    auto_discover: bool = True,
    credentials_path: Path | None = None,
) -> DendrobiumSettings:
    """Resolve settings: defaults -> file -> local ZAP -> stored credentials -> env -> CLI."""
    active_env = env if env is not None else os.environ
    merged = _load_packaged_defaults()
    user_zap_raw: dict[str, Any] = {}

    resolved_cfg_path = config_path
    if resolved_cfg_path is None and active_env.get("DENDROBIUM_CONFIG"):
        resolved_cfg_path = Path(active_env["DENDROBIUM_CONFIG"])
    elif resolved_cfg_path is None and auto_discover:
        candidate = Path(DEFAULT_PROJECT_CONFIG_FILENAME)
        if candidate.is_file():
            resolved_cfg_path = candidate

    if resolved_cfg_path is not None:
        if not resolved_cfg_path.is_file():
            raise SettingsError(f"Configuration file not found: '{resolved_cfg_path}'")
        try:
            user_raw = json.loads(resolved_cfg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SettingsError(
                f"Failed to parse configuration file '{resolved_cfg_path}': {exc}"
            ) from exc
        if not isinstance(user_raw, dict):
            raise SettingsError(
                f"Configuration file '{resolved_cfg_path}' must contain a JSON object"
            )
        if isinstance(user_raw.get("zap"), dict):
            user_zap_raw = dict(user_raw["zap"])
        merged = _deep_merge(merged, user_raw)

    base_raw = dict(merged.get("baseline", {}))
    zap_raw = dict(merged.get("zap", {}))
    nmap_raw = dict(merged.get("nmap", {}))
    store_raw = dict(merged.get("storage", {}))

    # Environment variable overrides
    env_map: tuple[tuple[dict[str, Any], str, tuple[str, ...]], ...] = (
        (base_raw, "timeout", ("DENDROBIUM_BASELINE_TIMEOUT",)),
        (base_raw, "legacy_tls_probe_timeout", ("DENDROBIUM_BASELINE_TLS_PROBE_TIMEOUT",)),
        (base_raw, "max_redirects", ("DENDROBIUM_BASELINE_MAX_REDIRECTS",)),
        (base_raw, "cors_probe_origin", ("DENDROBIUM_CORS_PROBE_ORIGIN",)),
        (base_raw, "min_hsts_max_age", ("DENDROBIUM_MIN_HSTS_MAX_AGE",)),
        (zap_raw, "base_url", ("DENDROBIUM_ZAP_URL", "ZAP_API_URL")),
        (zap_raw, "api_key", ("DENDROBIUM_ZAP_API_KEY", "ZAP_API_KEY")),
        (zap_raw, "request_timeout", ("DENDROBIUM_ZAP_REQUEST_TIMEOUT",)),
        (zap_raw, "spider_timeout", ("DENDROBIUM_ZAP_SPIDER_TIMEOUT",)),
        (zap_raw, "pscan_timeout", ("DENDROBIUM_ZAP_PSCAN_TIMEOUT",)),
        (zap_raw, "ascan_timeout", ("DENDROBIUM_ZAP_ASCAN_TIMEOUT",)),
        (zap_raw, "poll_interval", ("DENDROBIUM_ZAP_POLL_INTERVAL",)),
        (zap_raw, "spider_max_children", ("DENDROBIUM_ZAP_SPIDER_MAX_CHILDREN",)),
        (zap_raw, "alert_page_size", ("DENDROBIUM_ZAP_ALERT_PAGE_SIZE",)),
        (zap_raw, "auto_discover_local", ("DENDROBIUM_ZAP_AUTO_DISCOVER",)),
        (zap_raw, "local_config_path", ("DENDROBIUM_ZAP_CONFIG_XML",)),
        (zap_raw, "probe_timeout", ("DENDROBIUM_ZAP_PROBE_TIMEOUT",)),
        (zap_raw, "auto_start", ("DENDROBIUM_ZAP_AUTO_START",)),
        (zap_raw, "binary_path", ("DENDROBIUM_ZAP_BIN",)),
        (zap_raw, "startup_timeout", ("DENDROBIUM_ZAP_STARTUP_TIMEOUT",)),
        (nmap_raw, "mode", ("DENDROBIUM_NMAP_MODE",)),
        (nmap_raw, "binary_path", ("DENDROBIUM_NMAP_BIN",)),
        (nmap_raw, "timeout", ("DENDROBIUM_NMAP_TIMEOUT",)),
        (nmap_raw, "scripts", ("DENDROBIUM_NMAP_SCRIPTS",)),
        (nmap_raw, "check_exposed_http_port", ("DENDROBIUM_NMAP_CHECK_HTTP_PORT",)),
        (store_raw, "scans_dir", ("DENDROBIUM_SCANS_DIR",)),
    )
    for target_dict, field_key, env_names in env_map:
        for env_name in env_names:
            val = active_env.get(env_name)
            if val is not None and val != "":
                target_dict[field_key] = val
                break

    env_zap_url = bool(active_env.get("DENDROBIUM_ZAP_URL") or active_env.get("ZAP_API_URL"))
    env_api_key = bool(active_env.get("DENDROBIUM_ZAP_API_KEY") or active_env.get("ZAP_API_KEY"))
    explicit_zap_url = (zap_url is not None) or env_zap_url
    explicit_api_key = (
        (zap_api_key is not None)
        or env_api_key
        or bool(str(user_zap_raw.get("api_key", "")).strip())
    )

    auto_discover_local = _parse_bool(
        zap_raw.get("auto_discover_local", True), "zap.auto_discover_local"
    )
    fallback_ports = _parse_fallback_ports(
        zap_raw.get("fallback_ports", [8080, 8081, 8090]), "zap.fallback_ports"
    )
    probe_timeout = _parse_positive_float(zap_raw.get("probe_timeout", 2.0), "zap.probe_timeout")
    local_config_path_str = str(zap_raw.get("local_config_path", "")).strip()

    if (auto_discover and auto_discover_local) or local_config_path_str:
        explicit_xml_path = Path(local_config_path_str) if local_config_path_str else None
        local_zap = discover_local_zap_config(explicit_xml_path, env=active_env)
        if local_zap is not None:
            if not explicit_api_key and not local_zap.disable_key and local_zap.api_key:
                zap_raw["api_key"] = local_zap.api_key
            if not explicit_zap_url and local_zap.port is not None:
                zap_raw["base_url"] = f"http://{local_zap.host}:{local_zap.port}"

    if credentials_path is not None or auto_discover:
        try:
            stored_creds = load_zap_credentials(path=credentials_path, env=active_env)
        except CredentialStoreError as exc:
            raise SettingsError(
                f"{exc} Run 'dendrobium --clear-zap-key' or 'dendrobium --save-zap-key' to reset."
            ) from exc
        if stored_creds is not None:
            if not ((zap_api_key is not None) or env_api_key) and stored_creds.api_key:
                zap_raw["api_key"] = stored_creds.api_key
            if not explicit_zap_url and stored_creds.base_url:
                zap_raw["base_url"] = stored_creds.base_url

    # Explicit CLI overrides (highest priority)
    if zap_url is not None:
        zap_raw["base_url"] = zap_url
    if zap_api_key is not None:
        zap_raw["api_key"] = zap_api_key
    if zap_auto_start is not None:
        zap_raw["auto_start"] = zap_auto_start
    if zap_binary_path is not None:
        zap_raw["binary_path"] = zap_binary_path
    if nmap_mode is not None:
        nmap_raw["mode"] = nmap_mode
    if nmap_binary_path is not None:
        nmap_raw["binary_path"] = nmap_binary_path
    if nmap_timeout is not None:
        nmap_raw["timeout"] = nmap_timeout
    if nmap_scripts is not None:
        nmap_raw["scripts"] = list(nmap_scripts)
    if nmap_check_exposed_http_port is not None:
        nmap_raw["check_exposed_http_port"] = nmap_check_exposed_http_port

    baseline_settings = BaselineSettings(
        timeout=_parse_positive_float(base_raw.get("timeout"), "baseline.timeout"),
        legacy_tls_probe_timeout=_parse_positive_float(
            base_raw.get("legacy_tls_probe_timeout"), "baseline.legacy_tls_probe_timeout"
        ),
        max_redirects=_parse_positive_int(
            base_raw.get("max_redirects"), "baseline.max_redirects", allow_zero=True
        ),
        cors_probe_origin=str(base_raw.get("cors_probe_origin", "")).strip(),
        min_hsts_max_age=_parse_positive_int(
            base_raw.get("min_hsts_max_age"), "baseline.min_hsts_max_age"
        ),
    )

    zap_base_url = str(zap_raw.get("base_url", "")).strip().rstrip("/")
    if not zap_base_url:
        raise SettingsError("Setting 'zap.base_url' must not be empty")

    zap_settings = ZapSettings(
        base_url=zap_base_url,
        api_key=str(zap_raw.get("api_key", "")),
        request_timeout=_parse_positive_float(
            zap_raw.get("request_timeout"), "zap.request_timeout"
        ),
        spider_timeout=_parse_positive_float(zap_raw.get("spider_timeout"), "zap.spider_timeout"),
        pscan_timeout=_parse_positive_float(zap_raw.get("pscan_timeout"), "zap.pscan_timeout"),
        ascan_timeout=_parse_positive_float(zap_raw.get("ascan_timeout"), "zap.ascan_timeout"),
        poll_interval=_parse_positive_float(
            zap_raw.get("poll_interval"), "zap.poll_interval", allow_zero=True
        ),
        spider_max_children=_parse_positive_int(
            zap_raw.get("spider_max_children"), "zap.spider_max_children", allow_zero=True
        ),
        alert_page_size=_parse_positive_int(zap_raw.get("alert_page_size"), "zap.alert_page_size"),
        auto_discover_local=auto_discover_local,
        fallback_ports=fallback_ports,
        probe_timeout=probe_timeout,
        allow_port_fallback=not explicit_zap_url,
        auto_start=_parse_bool(zap_raw.get("auto_start", True), "zap.auto_start"),
        binary_path=str(zap_raw.get("binary_path", "")).strip(),
        startup_timeout=_parse_positive_float(
            zap_raw.get("startup_timeout", 90.0), "zap.startup_timeout"
        ),
    )

    nmap_settings = NmapSettings(
        mode=_parse_nmap_mode(nmap_raw.get("mode", "auto"), "nmap.mode"),
        binary_path=str(nmap_raw.get("binary_path", "")).strip(),
        timeout=_parse_positive_float(nmap_raw.get("timeout", 90.0), "nmap.timeout"),
        scripts=_parse_nmap_scripts(
            nmap_raw.get(
                "scripts",
                ["ssl-enum-ciphers", "ssl-cert", "ssl-dh-params", "http-methods"],
            ),
            "nmap.scripts",
        ),
        check_exposed_http_port=_parse_bool(
            nmap_raw.get("check_exposed_http_port", True), "nmap.check_exposed_http_port"
        ),
    )

    scans_dir_str = str(store_raw.get("scans_dir", "")).strip()
    if not scans_dir_str:
        raise SettingsError("Setting 'storage.scans_dir' must not be empty")

    return DendrobiumSettings(
        baseline=baseline_settings,
        zap=zap_settings,
        nmap=nmap_settings,
        storage=StorageSettings(scans_dir=Path(scans_dir_str)),
    )
