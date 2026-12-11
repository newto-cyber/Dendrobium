"""OWASP ZAP REST API daemon client wrapper."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import json
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from dendrobium.config.settings import ZapSettings, load_settings
from dendrobium.scanner.zap.daemon import (
    ManagedZapDaemon,
    find_zap_binary,
)

ProgressCallback = Callable[[str], None]
HttpGetCallable = Callable[[str, dict[str, str], float], bytes]
BinaryResolverCallable = Callable[[str], str | None]


class ZapScannerError(Exception):
    """Raised when the OWASP ZAP daemon cannot be reached or returns an API error."""


class ZapAuthError(ZapScannerError):
    """Raised when the OWASP ZAP daemon rejects the configured API key."""


class _ZapConnectionError(ZapScannerError):
    """Internal error raised when a ZAP endpoint is unreachable over TCP/HTTP."""


def _default_zap_settings() -> ZapSettings:
    return load_settings(auto_discover=False).zap


@dataclass(frozen=True)
class ZapConfig:
    """Connection, timeout, and pagination settings resolved from DendrobiumSettings."""

    base_url: str = field(default_factory=lambda: _default_zap_settings().base_url)
    api_key: str = field(default_factory=lambda: _default_zap_settings().api_key)
    request_timeout: float = field(default_factory=lambda: _default_zap_settings().request_timeout)
    spider_timeout: float = field(default_factory=lambda: _default_zap_settings().spider_timeout)
    pscan_timeout: float = field(default_factory=lambda: _default_zap_settings().pscan_timeout)
    ascan_timeout: float = field(default_factory=lambda: _default_zap_settings().ascan_timeout)
    poll_interval: float = field(default_factory=lambda: _default_zap_settings().poll_interval)
    spider_max_children: int = field(
        default_factory=lambda: _default_zap_settings().spider_max_children
    )
    alert_page_size: int = field(default_factory=lambda: _default_zap_settings().alert_page_size)
    fallback_ports: tuple[int, ...] = field(
        default_factory=lambda: _default_zap_settings().fallback_ports
    )
    probe_timeout: float = field(default_factory=lambda: _default_zap_settings().probe_timeout)
    allow_port_fallback: bool = field(
        default_factory=lambda: _default_zap_settings().allow_port_fallback
    )
    auto_start: bool = field(default_factory=lambda: _default_zap_settings().auto_start)
    binary_path: str = field(default_factory=lambda: _default_zap_settings().binary_path)
    startup_timeout: float = field(default_factory=lambda: _default_zap_settings().startup_timeout)

    @classmethod
    def from_settings(cls, zap_settings: ZapSettings) -> ZapConfig:
        """Create a ZapConfig from resolved ZapSettings."""
        return cls(
            base_url=zap_settings.base_url,
            api_key=zap_settings.api_key,
            request_timeout=zap_settings.request_timeout,
            spider_timeout=zap_settings.spider_timeout,
            pscan_timeout=zap_settings.pscan_timeout,
            ascan_timeout=zap_settings.ascan_timeout,
            poll_interval=zap_settings.poll_interval,
            spider_max_children=zap_settings.spider_max_children,
            alert_page_size=zap_settings.alert_page_size,
            fallback_ports=zap_settings.fallback_ports,
            probe_timeout=zap_settings.probe_timeout,
            allow_port_fallback=zap_settings.allow_port_fallback,
            auto_start=zap_settings.auto_start,
            binary_path=zap_settings.binary_path,
            startup_timeout=zap_settings.startup_timeout,
        )


def _default_http_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
    req = urllib.request.Request(url, method="GET", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


class ZapClient:
    """Zero-dependency client driving OWASP ZAP Spider, Passive Scan, and Active Scan."""

    def __init__(
        self,
        config: ZapConfig | ZapSettings | None = None,
        *,
        http_get: HttpGetCallable | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
        daemon_factory: Callable[..., Any] | None = None,
        binary_resolver: BinaryResolverCallable | None = None,
    ) -> None:
        if config is None:
            self.config = ZapConfig.from_settings(load_settings().zap)
        elif isinstance(config, ZapSettings):
            self.config = ZapConfig.from_settings(config)
        else:
            self.config = config
        self._active_base_url = self.config.base_url.rstrip("/")
        self._active_api_key = self.config.api_key
        self._custom_http_get = http_get is not None
        self._http_get = http_get if http_get is not None else _default_http_get
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._daemon_factory = daemon_factory
        self._binary_resolver = binary_resolver

    def _request_json_at(
        self,
        base_url: str,
        path: str,
        params: dict[str, str | int] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = f"{base_url.rstrip('/')}{path}{query}"
        headers = {"Accept": "application/json"}
        if self._active_api_key:
            headers["X-ZAP-API-Key"] = self._active_api_key

        eff_timeout = timeout if timeout is not None else self.config.request_timeout
        try:
            raw_bytes = self._http_get(url, headers, eff_timeout)
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read(2048).decode("utf-8", errors="replace")
            except OSError:
                pass
            finally:
                exc.close()
            if exc.code in (401, 403) or "bad_api_key" in body.lower():
                raise ZapAuthError(
                    "OWASP ZAP rejected the API request (HTTP "
                    f"{exc.code}). Run 'dendrobium --save-zap-key' to store your API key "
                    "securely, set DENDROBIUM_ZAP_API_KEY, or pass --zap-api-key."
                ) from exc
            raise ZapScannerError(
                f"OWASP ZAP API error on {path}: HTTP {exc.code} {body}".strip()
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise _ZapConnectionError(
                f"Unable to reach OWASP ZAP daemon at {base_url} ({reason}). "
                "Ensure ZAP is running at the configured zap.base_url (in dendrobium.json, "
                "DENDROBIUM_ZAP_URL, or --zap-url)."
            ) from exc

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ZapScannerError(f"Invalid JSON returned by OWASP ZAP at {path}: {exc}") from exc

        if not isinstance(payload, dict):
            raise ZapScannerError(f"Unexpected response format from OWASP ZAP at {path}")

        if "code" in payload and "message" in payload and len(payload) <= 3:
            if str(payload["code"]).lower() == "bad_api_key":
                raise ZapAuthError(
                    f"OWASP ZAP API error ({payload['code']}): {payload['message']}. "
                    "Run 'dendrobium --save-zap-key' to store your API key securely, "
                    "set DENDROBIUM_ZAP_API_KEY, or pass --zap-api-key."
                )
            raise ZapScannerError(f"OWASP ZAP API error ({payload['code']}): {payload['message']}")
        return payload

    def _request_json(
        self, path: str, params: dict[str, str | int] | None = None
    ) -> dict[str, Any]:
        return self._request_json_at(self._active_base_url, path, params)

    def resolve_endpoint(self, *, on_progress: ProgressCallback | None = None) -> str:
        """Probe active/fallback local ZAP endpoints and return the detected ZAP version."""
        initial_url = self._active_base_url
        candidates: list[str] = [initial_url]
        if self.config.allow_port_fallback:
            for port in self.config.fallback_ports:
                cand = f"http://127.0.0.1:{port}"
                if cand not in candidates:
                    candidates.append(cand)

        probe_timeout = (
            min(self.config.probe_timeout, self.config.request_timeout)
            if len(candidates) > 1
            else self.config.request_timeout
        )

        last_exc: _ZapConnectionError | None = None
        for candidate in candidates:
            try:
                res = self._request_json_at(
                    candidate, "/JSON/core/view/version/", timeout=probe_timeout
                )
            except _ZapConnectionError as exc:
                last_exc = exc
                continue

            self._active_base_url = candidate
            if candidate != initial_url and on_progress is not None:
                on_progress(f"Auto-switched to OWASP ZAP daemon at {candidate}")
            return str(res.get("version", "unknown"))

        tried = ", ".join(candidates)
        detail = f" ({last_exc})" if last_exc is not None and len(candidates) == 1 else ""
        raise ZapScannerError(
            f"Unable to reach OWASP ZAP daemon (tried: {tried}){detail}. "
            "Ensure ZAP is running or pass --zap-url."
        ) from last_exc

    def get_version(self) -> str:
        """Verify connectivity and return the running OWASP ZAP version."""
        res = self._request_json("/JSON/core/view/version/")
        return str(res.get("version", "unknown"))

    def access_url(self, target_url: str) -> None:
        """Seed the target URL in ZAP's site tree."""
        self._request_json(
            "/JSON/core/action/accessUrl/",
            {"url": target_url, "followRedirects": "true"},
        )

    def run_spider(
        self,
        target_url: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """Execute ZAP traditional spider against target_url until completion or timeout."""
        start_res = self._request_json(
            "/JSON/spider/action/scan/",
            {
                "url": target_url,
                "maxChildren": self.config.spider_max_children,
                "recurse": "true",
            },
        )
        scan_id = str(start_res.get("scan", "0"))
        deadline = self._clock() + self.config.spider_timeout
        last_pct = -1

        while True:
            status_res = self._request_json("/JSON/spider/view/status/", {"scanId": scan_id})
            pct = int(status_res.get("status", 0))
            if on_progress is not None and pct != last_pct:
                on_progress(f"ZAP Spider progress: {pct}%")
                last_pct = pct
            if pct >= 100:
                return
            if self._clock() >= deadline:
                self._request_json("/JSON/spider/action/stop/", {"scanId": scan_id})
                if on_progress is not None:
                    on_progress("ZAP Spider reached timeout; stopped gracefully")
                return
            self._sleep(self.config.poll_interval)

    def wait_for_passive_scan(
        self,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """Wait for ZAP's passive scan queue to drain."""
        deadline = self._clock() + self.config.pscan_timeout
        while True:
            res = self._request_json("/JSON/pscan/view/recordsToScan/")
            remaining = int(res.get("recordsToScan", 0))
            if remaining <= 0:
                if on_progress is not None:
                    on_progress("ZAP Passive Scan queue drained (0 remaining)")
                return
            if on_progress is not None:
                on_progress(f"ZAP Passive Scan records remaining: {remaining}")
            if self._clock() >= deadline:
                if on_progress is not None:
                    on_progress("ZAP Passive Scan wait reached timeout; continuing")
                return
            self._sleep(self.config.poll_interval)

    def run_active_scan(
        self,
        target_url: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> None:
        """Execute ZAP active scan against target_url until completion or timeout."""
        start_res = self._request_json(
            "/JSON/ascan/action/scan/",
            {
                "url": target_url,
                "recurse": "true",
                "inScopeOnly": "false",
            },
        )
        scan_id = str(start_res.get("scan", "0"))
        deadline = self._clock() + self.config.ascan_timeout
        last_pct = -1

        while True:
            status_res = self._request_json("/JSON/ascan/view/status/", {"scanId": scan_id})
            pct = int(status_res.get("status", 0))
            if on_progress is not None and pct != last_pct:
                on_progress(f"ZAP Active Scan progress: {pct}%")
                last_pct = pct
            if pct >= 100:
                return
            if self._clock() >= deadline:
                self._request_json("/JSON/ascan/action/stop/", {"scanId": scan_id})
                if on_progress is not None:
                    on_progress("ZAP Active Scan reached timeout; stopped gracefully")
                return
            self._sleep(self.config.poll_interval)

    def get_alerts(self, target_url: str) -> list[dict[str, Any]]:
        """Retrieve all ZAP alerts matching target_url's origin/base URL with pagination."""
        parsed = urllib.parse.urlparse(target_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else target_url
        page_size = self.config.alert_page_size
        all_alerts: list[dict[str, Any]] = []
        start = 0

        while True:
            res = self._request_json(
                "/JSON/core/view/alerts/",
                {
                    "baseurl": base_origin,
                    "start": start,
                    "count": page_size,
                },
            )
            batch = res.get("alerts", [])
            if not isinstance(batch, list) or not batch:
                break
            all_alerts.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < page_size:
                break
            start += page_size
        return all_alerts

    def _run_scan_sequence(
        self,
        target_url: str,
        version: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> list[dict[str, Any]]:
        if on_progress is not None:
            on_progress(f"Connected to OWASP ZAP daemon v{version} at {self._active_base_url}")
        self.access_url(target_url)
        self.run_spider(target_url, on_progress=on_progress)
        self.wait_for_passive_scan(on_progress=on_progress)
        self.run_active_scan(target_url, on_progress=on_progress)
        self.wait_for_passive_scan(on_progress=on_progress)
        alerts = self.get_alerts(target_url)
        if on_progress is not None:
            on_progress(f"Fetched {len(alerts)} raw alert instance(s) from OWASP ZAP")
        return alerts

    def scan_target(
        self,
        target_url: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> list[dict[str, Any]]:
        """Run full ZAP workflow, auto-starting a local headless daemon if none is reachable."""
        try:
            version = self.resolve_endpoint(on_progress=on_progress)
            return self._run_scan_sequence(target_url, version, on_progress=on_progress)
        except ZapAuthError:
            raise
        except ZapScannerError:
            can_autostart = (
                self.config.auto_start
                and self.config.allow_port_fallback
                and (not self._custom_http_get or self._daemon_factory is not None)
            )
            if not can_autostart:
                raise
            resolver = (
                self._binary_resolver if self._binary_resolver is not None else find_zap_binary
            )
            binary = resolver(self.config.binary_path)
            if not binary:
                raise

            factory = self._daemon_factory if self._daemon_factory is not None else ManagedZapDaemon
            prev_url = self._active_base_url
            prev_key = self._active_api_key
            with factory(
                binary,
                startup_timeout=self.config.startup_timeout,
                request_timeout=self.config.request_timeout,
                on_progress=on_progress,
            ) as daemon:
                self._active_base_url = daemon.base_url
                self._active_api_key = daemon.api_key
                try:
                    return self._run_scan_sequence(
                        target_url, daemon.version, on_progress=on_progress
                    )
                finally:
                    self._active_base_url = prev_url
                    self._active_api_key = prev_key
