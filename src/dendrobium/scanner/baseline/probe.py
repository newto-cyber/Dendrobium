"""Passive HTTP and TLS handshake collector for baseline scans."""

from __future__ import annotations

from dataclasses import dataclass, field
from http.client import HTTPMessage
import socket
import ssl
from typing import Any
import urllib.error
from urllib.parse import urlparse
import urllib.request

from dendrobium import __version__
from dendrobium.config.settings import BaselineSettings, load_settings


def _default_baseline_settings() -> BaselineSettings:
    return load_settings(auto_discover=False).baseline


DEFAULT_USER_AGENT = f"Dendrobium/{__version__} (Passive Baseline Scanner)"


class ScanConnectionError(Exception):
    """Raised when a target cannot be reached over TCP/HTTP."""


@dataclass(frozen=True)
class TLSHandshakeInfo:
    """Observed TLS parameters from a passive handshake."""

    host: str
    port: int
    protocol_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    cert_valid: bool
    cert_error: str | None = None
    cert_not_after: str | None = None
    legacy_protocols_accepted: tuple[str, ...] = ()


@dataclass(frozen=True)
class PassiveTargetSnapshot:
    """Immutable snapshot of passive HTTP response and TLS state."""

    requested_url: str
    final_url: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    raw_set_cookies: tuple[str, ...] = ()
    redirect_chain: tuple[str, ...] = ()
    sent_origin: str = field(default_factory=lambda: _default_baseline_settings().cors_probe_origin)
    tls_info: TLSHandshakeInfo | None = None

    @property
    def is_final_https(self) -> bool:
        return urlparse(self.final_url).scheme.lower() == "https"

    def get_header(self, name: str) -> str | None:
        """Case-insensitive HTTP response header lookup."""
        target = name.lower()
        for key, val in self.headers.items():
            if key.lower() == target:
                return val
        return None


class _TrackingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Tracks HTTP redirect hops and enforces a strict maximum hop count."""

    def __init__(self, max_redirects: int) -> None:
        super().__init__()
        self.max_redirects = max_redirects
        self.visited: list[str] = []

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if len(self.visited) >= self.max_redirects:
            raise ScanConnectionError(
                f"Exceeded maximum redirects ({self.max_redirects}) starting from {req.full_url}"
            )
        self.visited.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _extract_headers_and_cookies(msg: HTTPMessage) -> tuple[dict[str, str], tuple[str, ...]]:
    """Extract normalized header map and raw individual Set-Cookie headers."""
    raw_cookies = tuple(c.strip() for c in (msg.get_all("Set-Cookie") or []) if c.strip())
    merged: dict[str, str] = {}
    for key in msg.keys():
        if key.lower() == "set-cookie":
            continue
        values = msg.get_all(key) or []
        merged[key] = ", ".join(v.strip() for v in values)
    return merged, raw_cookies


def _probe_legacy_tls_versions(host: str, port: int, probe_timeout: float) -> tuple[str, ...]:
    """Check whether deprecated TLSv1.0 or TLSv1.1 handshakes succeed."""
    accepted: list[str] = []
    candidates = (
        getattr(ssl.TLSVersion, "TLSv1", None),
        getattr(ssl.TLSVersion, "TLSv1_1", None),
    )
    for tls_ver in candidates:
        if tls_ver is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.minimum_version = tls_ver
            ctx.maximum_version = tls_ver
            with socket.create_connection((host, port), timeout=probe_timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    negotiated = ssock.version() or ""
                    if negotiated in ("TLSv1", "TLSv1.1"):
                        accepted.append(negotiated)
        except (ValueError, ssl.SSLError, OSError):
            continue
    return tuple(accepted)


def inspect_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    timeout: float | None = None,
    legacy_probe_timeout: float | None = None,
) -> TLSHandshakeInfo:
    """Perform a passive TLS handshake to inspect protocol, cipher, and certificate validity."""
    cfg = load_settings().baseline
    eff_timeout = timeout if timeout is not None else cfg.timeout
    eff_legacy_timeout = min(
        eff_timeout,
        legacy_probe_timeout if legacy_probe_timeout is not None else cfg.legacy_tls_probe_timeout,
    )

    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    cert_valid = False
    cert_error: str | None = None
    cert_not_after: str | None = None

    verified_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=eff_timeout) as raw_sock:
            with verified_ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                cert_valid = True
                protocol_version = ssock.version()
                cipher_tuple = ssock.cipher()
                if cipher_tuple is not None:
                    cipher_name = cipher_tuple[0]
                    cipher_bits = cipher_tuple[2]
                peer_cert = ssock.getpeercert()
                if isinstance(peer_cert, dict):
                    not_after = peer_cert.get("notAfter")
                    if isinstance(not_after, str):
                        cert_not_after = not_after
    except ssl.SSLCertVerificationError as exc:
        cert_valid = False
        cert_error = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        cert_valid = False
        cert_error = str(exc)
    except OSError as exc:
        raise ScanConnectionError(f"TLS connection to {host}:{port} failed: {exc}") from exc

    if not cert_valid:
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=eff_timeout) as raw_sock:
                with unverified_ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    protocol_version = ssock.version()
                    cipher_tuple = ssock.cipher()
                    if cipher_tuple is not None:
                        cipher_name = cipher_tuple[0]
                        cipher_bits = cipher_tuple[2]
        except (ssl.SSLError, OSError) as exc:
            if cert_error is None:
                cert_error = str(exc)

    legacy = _probe_legacy_tls_versions(host, port, eff_legacy_timeout)
    return TLSHandshakeInfo(
        host=host,
        port=port,
        protocol_version=protocol_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        cert_valid=cert_valid,
        cert_error=cert_error,
        cert_not_after=cert_not_after,
        legacy_protocols_accepted=legacy,
    )


def _execute_http_get(
    target_url: str,
    *,
    timeout: float,
    max_redirects: int,
    sent_origin: str,
    ssl_context: ssl.SSLContext,
) -> tuple[str, int, dict[str, str], tuple[str, ...], tuple[str, ...]]:
    redirect_tracker = _TrackingRedirectHandler(max_redirects=max_redirects)
    opener = urllib.request.build_opener(
        redirect_tracker,
        urllib.request.HTTPSHandler(context=ssl_context),
    )
    if urlparse(target_url).scheme.lower() not in {"http", "https"}:
        raise ScanConnectionError(f"Unsupported URL scheme for '{target_url}'")
    req = urllib.request.Request(  # noqa: S310
        target_url,
        method="GET",
        headers={
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Origin": sent_origin,
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(4096)
            headers, cookies = _extract_headers_and_cookies(resp.headers)
            final_url = resp.geturl()
            status_code = int(resp.status)
    except urllib.error.HTTPError as exc:
        if 300 <= int(exc.code) < 400:
            exc.close()
            raise ScanConnectionError(
                f"Redirect error from '{target_url}': HTTP {exc.code} {exc.msg}"
            ) from exc
        try:
            exc.read(4096)
        except OSError:
            pass
        headers, cookies = _extract_headers_and_cookies(exc.headers)
        final_url = exc.geturl() or target_url
        status_code = int(exc.code)
        exc.close()

    chain = (target_url, *redirect_tracker.visited)
    return final_url, status_code, headers, cookies, chain


def collect_passive_snapshot(
    target_url: str,
    *,
    baseline_settings: BaselineSettings | None = None,
    timeout: float | None = None,
    sent_origin: str | None = None,
) -> PassiveTargetSnapshot:
    """Perform passive HTTP GET + TLS inspection using configured BaselineSettings."""
    cfg = baseline_settings if baseline_settings is not None else load_settings().baseline
    eff_timeout = timeout if timeout is not None else cfg.timeout
    eff_origin = sent_origin if sent_origin is not None else cfg.cors_probe_origin

    verified_ctx = ssl.create_default_context()
    try:
        final_url, status_code, headers, cookies, chain = _execute_http_get(
            target_url,
            timeout=eff_timeout,
            max_redirects=cfg.max_redirects,
            sent_origin=eff_origin,
            ssl_context=verified_ctx,
        )
    except ScanConnectionError:
        raise
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            try:
                final_url, status_code, headers, cookies, chain = _execute_http_get(
                    target_url,
                    timeout=eff_timeout,
                    max_redirects=cfg.max_redirects,
                    sent_origin=eff_origin,
                    ssl_context=unverified_ctx,
                )
            except (urllib.error.URLError, OSError, ScanConnectionError) as retry_exc:
                raise ScanConnectionError(
                    f"Failed to connect to '{target_url}': {retry_exc}"
                ) from retry_exc
        else:
            raise ScanConnectionError(f"Failed to connect to '{target_url}': {reason}") from exc
    except OSError as exc:
        raise ScanConnectionError(f"Failed to connect to '{target_url}': {exc}") from exc

    tls_info: TLSHandshakeInfo | None = None
    parsed_final = urlparse(final_url)
    parsed_initial = urlparse(target_url)
    https_target = (
        parsed_final
        if parsed_final.scheme.lower() == "https"
        else (parsed_initial if parsed_initial.scheme.lower() == "https" else None)
    )
    if https_target is not None and https_target.hostname:
        port = https_target.port or 443
        tls_info = inspect_tls_endpoint(
            https_target.hostname,
            port,
            timeout=eff_timeout,
            legacy_probe_timeout=cfg.legacy_tls_probe_timeout,
        )

    return PassiveTargetSnapshot(
        requested_url=target_url,
        final_url=final_url,
        status_code=status_code,
        headers=headers,
        raw_set_cookies=cookies,
        redirect_chain=chain,
        sent_origin=eff_origin,
        tls_info=tls_info,
    )
