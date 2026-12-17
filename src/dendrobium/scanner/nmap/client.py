"""Subprocess wrapper and XML parser for defensive Nmap TLS and HTTP inspection."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlparse
from xml.etree import ElementTree

from dendrobium.config.environment import install_command_for, load_or_detect_environment
from dendrobium.config.settings import NmapSettings, load_settings
from dendrobium.scanner.zap.client import ProgressCallback

NmapRunnerCallable = Callable[[list[str], float], tuple[int, str, str]]
BinaryResolverCallable = Callable[[str], str | None]

_SAFE_URL_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%-]+$")
_WINDOWS_DEFAULT_PATHS: tuple[Path, ...] = (
    Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
    Path(r"C:\Program Files\Nmap\nmap.exe"),
)


class NmapScannerError(Exception):
    """Raised when Nmap execution fails, times out, or produces invalid XML."""


@dataclass(frozen=True)
class NmapPortResult:
    """Observed TCP/UDP port state and service metadata from Nmap."""

    port: int
    protocol: str
    state: str
    service_name: str = ""
    product: str = ""
    version: str = ""


@dataclass(frozen=True)
class NmapTlsCipher:
    """Single cipher suite accepted by the target under a TLS/SSL protocol."""

    protocol: str
    name: str
    strength: str


@dataclass(frozen=True)
class NmapTlsResult:
    """Aggregated TLS/SSL findings parsed from ssl-enum-ciphers, ssl-cert, and ssl-dh-params."""

    protocols: tuple[str, ...] = ()
    ciphers: tuple[NmapTlsCipher, ...] = ()
    least_strength: str | None = None
    cert_subject_cn: str | None = None
    cert_issuer_cn: str | None = None
    cert_pubkey_type: str | None = None
    cert_pubkey_bits: int | None = None
    cert_sig_algo: str | None = None
    cert_not_after: str | None = None
    ssl_enum_ran: bool = False
    ssl_cert_ran: bool = False
    dh_script_ran: bool = False
    dh_vulnerable: bool = False
    dh_details: tuple[str, ...] = ()


@dataclass(frozen=True)
class NmapHttpMethodsResult:
    """HTTP methods discovered by Nmap's http-methods NSE script."""

    checked: bool = False
    supported_methods: tuple[str, ...] = ()
    risky_methods: tuple[str, ...] = ()


@dataclass(frozen=True)
class NmapScanResult:
    """Structured results parsed from a single Nmap XML run."""

    host: str
    target_port: int
    is_https: bool
    ports: dict[int, NmapPortResult]
    tls: NmapTlsResult
    http_methods: NmapHttpMethodsResult
    configured_scripts: tuple[str, ...] = ()
    raw_command: tuple[str, ...] = ()


def find_nmap_binary(binary_path: str = "", *, platform: str | None = None) -> str | None:
    """Locate the Nmap executable from explicit path, PATH, or standard Windows install paths."""
    cleaned = binary_path.strip()
    if cleaned:
        explicit = Path(cleaned)
        if explicit.is_file():
            return str(explicit)
        resolved = shutil.which(cleaned)
        if resolved:
            return resolved
        return None

    on_path = shutil.which("nmap")
    if on_path:
        return on_path

    active_platform = platform if platform is not None else sys.platform
    if active_platform == "win32":
        for candidate in _WINDOWS_DEFAULT_PATHS:
            if candidate.is_file():
                return str(candidate)
    return None


def _is_ipv6_address(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address)
    except ValueError:
        return False


def build_nmap_command(
    binary: str,
    target_url: str,
    *,
    scripts: tuple[str, ...],
    check_exposed_http_port: bool,
) -> tuple[list[str], str, int, bool]:
    """Construct a safe argument list for Nmap without invoking a shell."""
    parsed = urlparse(target_url)
    host = parsed.hostname
    if not host or host.startswith("-") or any(ch.isspace() for ch in host):
        raise NmapScannerError(f"Invalid target hostname for Nmap scan: {target_url!r}")

    is_https = parsed.scheme.lower() == "https"
    target_port = parsed.port or (443 if is_https else 80)

    if is_https and target_port == 443 and check_exposed_http_port:
        ports_arg = "80,443"
    else:
        ports_arg = str(target_port)

    active_scripts = (
        tuple(scripts) if is_https else tuple(s for s in scripts if not s.startswith("ssl-"))
    )
    if target_port not in {80, 443}:
        cli_scripts = tuple(s if s.startswith("+") else f"+{s}" for s in active_scripts)
    else:
        cli_scripts = active_scripts

    cmd = [binary, "-Pn", "-sT", "-p", ports_arg]
    if _is_ipv6_address(host):
        cmd.append("-6")
    if cli_scripts:
        cmd.extend(["--script", ",".join(cli_scripts)])
    if (
        "http-methods" in active_scripts
        and parsed.path
        and parsed.path != "/"
        and _SAFE_URL_PATH_RE.match(parsed.path)
    ):
        cmd.extend(["--script-args", f"http-methods.url-path={parsed.path}"])
    cmd.extend(["-oX", "-", host])
    return cmd, host, target_port, is_https


def _parse_ssl_enum_ciphers(script_elem: ElementTree.Element) -> dict[str, object]:
    protocols: list[str] = []
    ciphers: list[NmapTlsCipher] = []
    least_strength: str | None = None

    for child in script_elem:
        key = child.attrib.get("key", "")
        if child.tag == "elem" and key == "least strength" and child.text:
            least_strength = child.text.strip()
        elif child.tag == "table" and key:
            proto_name = key.strip()
            protocols.append(proto_name)
            for sub in child:
                if sub.tag == "elem" and sub.attrib.get("key") == "least strength" and sub.text:
                    candidate = sub.text.strip()
                    if least_strength is None or candidate > least_strength:
                        least_strength = candidate
                elif sub.tag == "table" and sub.attrib.get("key") == "ciphers":
                    for cipher_table in sub.findall("table"):
                        c_name = ""
                        c_strength = ""
                        for elem in cipher_table.findall("elem"):
                            ekey = elem.attrib.get("key", "")
                            if ekey == "name" and elem.text:
                                c_name = elem.text.strip()
                            elif ekey == "strength" and elem.text:
                                c_strength = elem.text.strip()
                        if c_name:
                            ciphers.append(
                                NmapTlsCipher(
                                    protocol=proto_name,
                                    name=c_name,
                                    strength=c_strength or "unknown",
                                )
                            )

    if not protocols:
        output = script_elem.attrib.get("output", "")
        for match in re.finditer(r"(SSLv[23]|TLSv1(?:\.\d)?)\s*:", output):
            proto = match.group(1)
            if proto not in protocols:
                protocols.append(proto)
        if least_strength is None:
            ls_match = re.search(r"least strength:\s*([A-F])", output, re.IGNORECASE)
            if ls_match:
                least_strength = ls_match.group(1).upper()

    return {
        "protocols": tuple(protocols),
        "ciphers": tuple(ciphers),
        "least_strength": least_strength,
    }


def _parse_ssl_cert(script_elem: ElementTree.Element) -> dict[str, object]:
    subject_cn: str | None = None
    issuer_cn: str | None = None
    pubkey_type: str | None = None
    pubkey_bits: int | None = None
    sig_algo: str | None = None
    not_after: str | None = None

    for table in script_elem.findall("table"):
        tkey = table.attrib.get("key", "")
        if tkey == "subject":
            cn_elem = table.find("./elem[@key='commonName']")
            if cn_elem is not None and cn_elem.text:
                subject_cn = cn_elem.text.strip()
        elif tkey == "issuer":
            cn_elem = table.find("./elem[@key='commonName']")
            if cn_elem is not None and cn_elem.text:
                issuer_cn = cn_elem.text.strip()
        elif tkey == "pubkey":
            type_elem = table.find("./elem[@key='type']")
            bits_elem = table.find("./elem[@key='bits']")
            if type_elem is not None and type_elem.text:
                pubkey_type = type_elem.text.strip()
            if bits_elem is not None and bits_elem.text and bits_elem.text.strip().isdigit():
                pubkey_bits = int(bits_elem.text.strip())
        elif tkey == "validity":
            na_elem = table.find("./elem[@key='notAfter']")
            if na_elem is not None and na_elem.text:
                not_after = na_elem.text.strip()

    sig_elem = script_elem.find("./elem[@key='sig_algo']")
    if sig_elem is not None and sig_elem.text:
        sig_algo = sig_elem.text.strip()

    return {
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "pubkey_type": pubkey_type,
        "pubkey_bits": pubkey_bits,
        "sig_algo": sig_algo,
        "not_after": not_after,
    }


def _parse_ssl_dh_params(script_elem: ElementTree.Element) -> tuple[bool, tuple[str, ...]]:
    vulnerable = False
    details: list[str] = []

    for vuln_table in script_elem.findall("table"):
        state_elem = vuln_table.find("./elem[@key='state']")
        title_elem = vuln_table.find("./elem[@key='title']")
        state_val = (
            state_elem.text.strip().upper() if state_elem is not None and state_elem.text else ""
        )
        if "VULNERABLE" in state_val:
            vulnerable = True
            vuln_id = vuln_table.attrib.get("key", "").strip()
            title_val = (
                title_elem.text.strip()
                if title_elem is not None and title_elem.text
                else vuln_id or "Weak Diffie-Hellman parameters"
            )
            details.append(title_val)

    output = script_elem.attrib.get("output", "")
    if "VULNERABLE" in output.upper():
        vulnerable = True
        if not details:
            first_line = next((ln.strip() for ln in output.splitlines() if ln.strip()), "")
            if first_line:
                details.append(first_line)

    return vulnerable, tuple(details)


def _parse_http_methods(script_elem: ElementTree.Element) -> NmapHttpMethodsResult:
    supported: list[str] = []
    risky: list[str] = []

    sup_table = script_elem.find("./table[@key='Supported Methods']")
    if sup_table is not None:
        for elem in sup_table.findall("elem"):
            if elem.text and elem.text.strip():
                method = elem.text.strip().upper()
                if method not in supported:
                    supported.append(method)

    risky_table = script_elem.find("./table[@key='Potentially risky methods']")
    if risky_table is not None:
        for elem in risky_table.findall("elem"):
            if elem.text and elem.text.strip():
                method = elem.text.strip().upper()
                if method not in risky:
                    risky.append(method)

    if not supported:
        output = script_elem.attrib.get("output", "")
        sup_match = re.search(r"Supported Methods:\s*(.+)", output, re.IGNORECASE)
        if sup_match:
            for tok in sup_match.group(1).split():
                method = tok.strip().upper()
                if method and method not in supported:
                    supported.append(method)
        risky_match = re.search(r"Potentially risky methods:\s*(.+)", output, re.IGNORECASE)
        if risky_match:
            for tok in risky_match.group(1).split():
                method = tok.strip().upper()
                if method and method not in risky:
                    risky.append(method)

    return NmapHttpMethodsResult(
        checked=True,
        supported_methods=tuple(supported),
        risky_methods=tuple(risky),
    )


def parse_nmap_xml(
    xml_text: str,
    *,
    host: str,
    target_port: int,
    is_https: bool,
    configured_scripts: tuple[str, ...] = (),
    raw_command: tuple[str, ...] = (),
) -> NmapScanResult:
    """Parse Nmap -oX XML output into an NmapScanResult."""
    if not xml_text.strip():
        raise NmapScannerError("Nmap produced empty XML output.")
    try:
        # Local Nmap XML output; Python stdlib Expat disables external entity resolution.
        root = ElementTree.fromstring(xml_text)  # noqa: S314
    except ElementTree.ParseError as exc:
        raise NmapScannerError(f"Failed to parse Nmap XML output: {exc}") from exc

    ports: dict[int, NmapPortResult] = {}
    tls_protocols: tuple[str, ...] = ()
    tls_ciphers: tuple[NmapTlsCipher, ...] = ()
    least_strength: str | None = None
    ssl_enum_ran = False
    cert_meta: dict[str, object] = {}
    ssl_cert_ran = False
    dh_script_ran = False
    dh_vulnerable = False
    dh_details: tuple[str, ...] = ()
    http_methods = NmapHttpMethodsResult()

    for port_elem in root.findall("./host/ports/port"):
        port_id_str = port_elem.attrib.get("portid", "")
        if not port_id_str.isdigit():
            continue
        port_id = int(port_id_str)
        protocol = port_elem.attrib.get("protocol", "tcp")
        state_elem = port_elem.find("state")
        state = state_elem.attrib.get("state", "unknown") if state_elem is not None else "unknown"
        svc_elem = port_elem.find("service")
        svc_name = svc_elem.attrib.get("name", "") if svc_elem is not None else ""
        svc_product = svc_elem.attrib.get("product", "") if svc_elem is not None else ""
        svc_version = svc_elem.attrib.get("version", "") if svc_elem is not None else ""

        ports[port_id] = NmapPortResult(
            port=port_id,
            protocol=protocol,
            state=state,
            service_name=svc_name,
            product=svc_product,
            version=svc_version,
        )

        if port_id != target_port:
            continue

        for script_elem in port_elem.findall("script"):
            sid = script_elem.attrib.get("id", "")
            if sid == "ssl-enum-ciphers":
                parsed_ciphers = _parse_ssl_enum_ciphers(script_elem)
                tls_protocols = parsed_ciphers["protocols"]  # type: ignore[assignment]
                tls_ciphers = parsed_ciphers["ciphers"]  # type: ignore[assignment]
                least_strength = parsed_ciphers["least_strength"]  # type: ignore[assignment]
                ssl_enum_ran = True
            elif sid == "ssl-cert":
                cert_meta = _parse_ssl_cert(script_elem)
                ssl_cert_ran = True
            elif sid == "ssl-dh-params":
                dh_script_ran = True
                dh_vulnerable, dh_details = _parse_ssl_dh_params(script_elem)
            elif sid == "http-methods":
                http_methods = _parse_http_methods(script_elem)

    tls_result = NmapTlsResult(
        protocols=tls_protocols,
        ciphers=tls_ciphers,
        least_strength=least_strength,
        cert_subject_cn=cert_meta.get("subject_cn"),  # type: ignore[arg-type]
        cert_issuer_cn=cert_meta.get("issuer_cn"),  # type: ignore[arg-type]
        cert_pubkey_type=cert_meta.get("pubkey_type"),  # type: ignore[arg-type]
        cert_pubkey_bits=cert_meta.get("pubkey_bits"),  # type: ignore[arg-type]
        cert_sig_algo=cert_meta.get("sig_algo"),  # type: ignore[arg-type]
        cert_not_after=cert_meta.get("not_after"),  # type: ignore[arg-type]
        ssl_enum_ran=ssl_enum_ran,
        ssl_cert_ran=ssl_cert_ran,
        dh_script_ran=dh_script_ran,
        dh_vulnerable=dh_vulnerable,
        dh_details=dh_details,
    )

    return NmapScanResult(
        host=host,
        target_port=target_port,
        is_https=is_https,
        ports=ports,
        tls=tls_result,
        http_methods=http_methods,
        configured_scripts=configured_scripts,
        raw_command=raw_command,
    )


def _default_run_subprocess(cmd: list[str], timeout: float) -> tuple[int, str, str]:
    proc = subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


class NmapClient:
    """Zero-dependency wrapper executing Nmap NSE scripts with structured XML parsing."""

    def __init__(
        self,
        config: NmapSettings | None = None,
        *,
        runner_fn: NmapRunnerCallable | None = None,
        binary_resolver: BinaryResolverCallable | None = None,
    ) -> None:
        self.config = config if config is not None else load_settings(auto_discover=False).nmap
        self._runner = runner_fn if runner_fn is not None else _default_run_subprocess
        self._binary_resolver = binary_resolver if binary_resolver is not None else find_nmap_binary

    def resolve_binary(self) -> str | None:
        """Return the resolved Nmap executable path, or None if unavailable."""
        return self._binary_resolver(self.config.binary_path)

    def is_available(self) -> bool:
        """Return True when Nmap can be executed."""
        return self.resolve_binary() is not None

    def scan_target(
        self,
        target_url: str,
        *,
        on_progress: ProgressCallback | None = None,
    ) -> NmapScanResult | None:
        """Run Nmap against target_url; return None on optional fallback when mode='auto'."""
        if self.config.mode == "never":
            return None

        binary = self.resolve_binary()
        if binary is None:
            profile, _ = load_or_detect_environment()
            install_cmd = install_command_for("nmap", profile)
            if self.config.mode == "always":
                raise NmapScannerError(
                    f"Nmap executable not found on PATH. Install with: {install_cmd} "
                    "(https://nmap.org/download.html), set nmap.binary_path in dendrobium.json, "
                    "or run without --nmap."
                )
            if on_progress is not None:
                on_progress(
                    f"Nmap not found on PATH; using native Python TLS checks (install with: {install_cmd})"
                )
            return None

        cmd, host, target_port, is_https = build_nmap_command(
            binary,
            target_url,
            scripts=self.config.scripts,
            check_exposed_http_port=self.config.check_exposed_http_port,
        )
        active_scripts = (
            tuple(self.config.scripts)
            if is_https
            else tuple(s for s in self.config.scripts if not s.startswith("ssl-"))
        )

        if on_progress is not None:
            on_progress("Nmap Scan progress: 0%")

        try:
            returncode, stdout, stderr = self._runner(cmd, self.config.timeout)
        except subprocess.TimeoutExpired as exc:
            reason = f"timed out after {self.config.timeout:.0f}s"
            if self.config.mode == "always":
                raise NmapScannerError(f"Nmap scan {reason} against {host}:{target_port}.") from exc
            if on_progress is not None:
                on_progress(f"Nmap Scan skipped ({reason}); using native Python TLS checks")
            return None
        except OSError as exc:
            if self.config.mode == "always":
                raise NmapScannerError(f"Failed to execute Nmap binary '{binary}': {exc}") from exc
            if on_progress is not None:
                on_progress(f"Nmap Scan skipped ({exc}); using native Python TLS checks")
            return None

        if returncode != 0 and not stdout.strip():
            detail = stderr.strip() or f"exit code {returncode}"
            if self.config.mode == "always":
                raise NmapScannerError(f"Nmap scan failed ({detail}).")
            if on_progress is not None:
                on_progress(f"Nmap Scan skipped ({detail}); using native Python TLS checks")
            return None

        try:
            result = parse_nmap_xml(
                stdout,
                host=host,
                target_port=target_port,
                is_https=is_https,
                configured_scripts=active_scripts,
                raw_command=tuple(cmd),
            )
        except NmapScannerError as exc:
            if self.config.mode == "always":
                raise
            if on_progress is not None:
                on_progress(f"Nmap Scan skipped ({exc}); using native Python TLS checks")
            return None

        if on_progress is not None:
            on_progress("Nmap Scan progress: 100%")
            ciphers_count = len(result.tls.ciphers)
            methods_count = len(result.http_methods.supported_methods)
            on_progress(
                f"Nmap Scan complete ({host}:{target_port}): "
                f"{len(result.ports)} port(s) inspected, "
                f"{ciphers_count} TLS cipher(s), {methods_count} HTTP method(s)"
            )
        return result
