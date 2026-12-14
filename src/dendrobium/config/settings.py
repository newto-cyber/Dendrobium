"""Centralized runtime settings loader (defaults -> config file -> env -> CLI)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
import json
import os
from pathlib import Path
import re
from typing import Any, Literal

DEFAULT_PROJECT_CONFIG_FILENAME = "dendrobium.json"
NmapMode = Literal["auto", "always", "never"]
_VALID_NMAP_MODES: tuple[NmapMode, ...] = ("auto", "always", "never")
_NMAP_SCRIPT_RE = re.compile(r"^[+]?[A-Za-z0-9._-]+$")


class SettingsError(Exception):
    """Raised when a settings file or environment variable contains invalid values."""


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
    zap_binary_path: str | None = None,
    nmap_mode: NmapMode | None = None,
    nmap_binary_path: str | None = None,
    nmap_timeout: float | None = None,
    nmap_scripts: Sequence[str] | None = None,
    nmap_check_exposed_http_port: bool | None = None,
    env: Mapping[str, str] | None = None,
    auto_discover: bool = True,
) -> DendrobiumSettings:
    """Resolve settings in precedence order: defaults -> config file -> env -> CLI."""
    active_env = env if env is not None else os.environ
    merged = _load_packaged_defaults()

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
        (zap_raw, "binary_path", ("DENDROBIUM_ZAP_BIN",)),
        (zap_raw, "startup_timeout", ("DENDROBIUM_ZAP_STARTUP_TIMEOUT",)),
        (zap_raw, "request_timeout", ("DENDROBIUM_ZAP_REQUEST_TIMEOUT",)),
        (zap_raw, "spider_timeout", ("DENDROBIUM_ZAP_SPIDER_TIMEOUT",)),
        (zap_raw, "pscan_timeout", ("DENDROBIUM_ZAP_PSCAN_TIMEOUT",)),
        (zap_raw, "ascan_timeout", ("DENDROBIUM_ZAP_ASCAN_TIMEOUT",)),
        (zap_raw, "poll_interval", ("DENDROBIUM_ZAP_POLL_INTERVAL",)),
        (zap_raw, "spider_max_children", ("DENDROBIUM_ZAP_SPIDER_MAX_CHILDREN",)),
        (zap_raw, "alert_page_size", ("DENDROBIUM_ZAP_ALERT_PAGE_SIZE",)),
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

    # Explicit CLI overrides (highest priority)
    if zap_url is not None:
        zap_raw["base_url"] = zap_url
    if zap_api_key is not None:
        zap_raw["api_key"] = zap_api_key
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
