"""HTTP security header and server banner checks (WSTG-INFO, WSTG-CONF, WSTG-CLNT)."""

from __future__ import annotations

import re

from dendrobium.config.settings import load_settings
from dendrobium.models.catalog import TechnicalCWECatalog
from dendrobium.models.scan import Finding
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot

_VERSION_TOKEN_RE = re.compile(r"(/\s*\d|\b\d+\.\d+)")
_HSTS_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)

_TECH_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Runtime",
)

_SAFE_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "origin",
        "strict-origin",
        "origin-when-cross-origin",
        "strict-origin-when-cross-origin",
    }
)
_KNOWN_REFERRER_POLICIES: frozenset[str] = _SAFE_REFERRER_POLICIES | frozenset(
    {"no-referrer-when-downgrade", "unsafe-url"}
)


def _parse_csp(raw_csp: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy header into {directive: [tokens]}."""
    directives: dict[str, list[str]] = {}
    for segment in raw_csp.split(";"):
        parts = segment.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name not in directives:
            directives[name] = [tok.lower() for tok in parts[1:]]
    return directives


def _check_server_banner(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    server = snapshot.get_header("Server")
    if not server:
        return catalog.create_finding(
            "INFO-SERVER-BANNER",
            status="pass",
            evidence="Server header is absent",
        )
    if _VERSION_TOKEN_RE.search(server):
        return catalog.create_finding(
            "INFO-SERVER-BANNER",
            status="fail",
            evidence=f"Server header exposes version details: '{server}'",
        )
    return catalog.create_finding(
        "INFO-SERVER-BANNER",
        status="pass",
        evidence=f"Server header omits version tokens: '{server}'",
    )


def _check_tech_headers(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    exposed: list[str] = []
    for hdr in _TECH_DISCLOSURE_HEADERS:
        val = snapshot.get_header(hdr)
        if val:
            exposed.append(f"{hdr}: {val}")
    if exposed:
        return catalog.create_finding(
            "INFO-TECH-HEADER",
            status="fail",
            evidence="Exposed technology headers: " + "; ".join(exposed),
        )
    return catalog.create_finding(
        "INFO-TECH-HEADER",
        status="pass",
        evidence="No framework disclosure headers present",
    )


def _check_hsts(
    snapshot: PassiveTargetSnapshot,
    catalog: TechnicalCWECatalog,
    min_hsts_max_age: int,
) -> Finding:
    if not snapshot.is_final_https:
        return catalog.create_finding(
            "CONF-HSTS",
            status="not_applicable",
            evidence="Final response served over plain HTTP; HSTS applies only to HTTPS responses",
        )
    hsts = snapshot.get_header("Strict-Transport-Security")
    if not hsts:
        return catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence="Strict-Transport-Security header missing on HTTPS response",
        )
    match = _HSTS_MAX_AGE_RE.search(hsts)
    if not match:
        return catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence=f"Strict-Transport-Security missing valid max-age directive: '{hsts}'",
        )
    max_age = int(match.group(1))
    if max_age < min_hsts_max_age:
        return catalog.create_finding(
            "CONF-HSTS",
            status="fail",
            evidence=(
                f"Strict-Transport-Security max-age={max_age} is below "
                f"recommended minimum ({min_hsts_max_age}s)"
            ),
        )
    return catalog.create_finding(
        "CONF-HSTS",
        status="pass",
        evidence=f"Strict-Transport-Security configured: '{hsts}'",
    )


def _check_csp(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    raw_csp = snapshot.get_header("Content-Security-Policy")
    if not raw_csp:
        return catalog.create_finding(
            "CONF-CSP",
            status="fail",
            evidence="Content-Security-Policy header missing",
        )
    directives = _parse_csp(raw_csp)
    script_tokens = directives.get("script-src")
    effective_name = "script-src"
    if script_tokens is None:
        script_tokens = directives.get("default-src")
        effective_name = "default-src"

    if script_tokens is None:
        return catalog.create_finding(
            "CONF-CSP",
            status="fail",
            evidence="Content-Security-Policy defines neither script-src nor default-src",
        )

    unsafe_found = [
        tok
        for tok in script_tokens
        if tok in {"'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:"}
    ]
    if unsafe_found:
        return catalog.create_finding(
            "CONF-CSP",
            status="fail",
            evidence=(
                f"CSP {effective_name} permits unsafe source(s): "
                + ", ".join(sorted(set(unsafe_found)))
            ),
        )
    return catalog.create_finding(
        "CONF-CSP",
        status="pass",
        evidence=f"CSP {effective_name} restricts script execution without unsafe tokens",
    )


def _check_clickjacking(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    xfo = (snapshot.get_header("X-Frame-Options") or "").strip().upper()
    raw_csp = snapshot.get_header("Content-Security-Policy") or ""
    csp_directives = _parse_csp(raw_csp) if raw_csp else {}
    ancestors = csp_directives.get("frame-ancestors")

    has_safe_ancestors = bool(ancestors) and "*" not in ancestors
    has_safe_xfo = xfo in {"DENY", "SAMEORIGIN"}

    if has_safe_ancestors:
        return catalog.create_finding(
            "CLNT-CLICKJACKING",
            status="pass",
            evidence="CSP frame-ancestors restricts framing: " + " ".join(ancestors or []),
        )
    if has_safe_xfo:
        return catalog.create_finding(
            "CLNT-CLICKJACKING",
            status="pass",
            evidence=f"X-Frame-Options restricts framing: '{xfo}'",
        )
    return catalog.create_finding(
        "CLNT-CLICKJACKING",
        status="fail",
        evidence="Neither X-Frame-Options (DENY/SAMEORIGIN) nor restrictive CSP frame-ancestors is set",
    )


def _check_mime_sniff(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    xcto = (snapshot.get_header("X-Content-Type-Options") or "").strip().lower()
    if xcto == "nosniff":
        return catalog.create_finding(
            "CONF-MIME-SNIFF",
            status="pass",
            evidence="X-Content-Type-Options: nosniff is set",
        )
    evidence = (
        "X-Content-Type-Options header missing"
        if not xcto
        else f"X-Content-Type-Options has unexpected value: '{xcto}'"
    )
    return catalog.create_finding(
        "CONF-MIME-SNIFF",
        status="fail",
        evidence=evidence,
    )


def _check_referrer_policy(
    snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog
) -> Finding:
    raw_ref = snapshot.get_header("Referrer-Policy")
    if not raw_ref:
        return catalog.create_finding(
            "CONF-REFERRER-POLICY",
            status="fail",
            evidence="Referrer-Policy header missing",
        )
    tokens = [t.strip().lower() for t in raw_ref.split(",") if t.strip()]
    recognized = [t for t in tokens if t in _KNOWN_REFERRER_POLICIES]
    effective = recognized[-1] if recognized else ""
    if effective in _SAFE_REFERRER_POLICIES:
        return catalog.create_finding(
            "CONF-REFERRER-POLICY",
            status="pass",
            evidence=f"Referrer-Policy configured safely: '{effective}'",
        )
    return catalog.create_finding(
        "CONF-REFERRER-POLICY",
        status="fail",
        evidence=f"Weak or unrecognized Referrer-Policy: '{raw_ref}'",
    )


def _check_cors(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    acao = (snapshot.get_header("Access-Control-Allow-Origin") or "").strip()
    acac = (snapshot.get_header("Access-Control-Allow-Credentials") or "").strip().lower() == "true"

    if not acao:
        return catalog.create_finding(
            "CLNT-CORS",
            status="pass",
            evidence="Access-Control-Allow-Origin header not set",
        )

    probe_origin = snapshot.sent_origin.lower()
    acao_lower = acao.lower()

    if acao == "*" and acac:
        return catalog.create_finding(
            "CLNT-CORS",
            status="fail",
            escalation="wildcard_origin_with_credentials",
            evidence="Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true",
        )
    if acao_lower == probe_origin and acac:
        return catalog.create_finding(
            "CLNT-CORS",
            status="fail",
            escalation="reflected_origin_with_credentials",
            evidence=(
                f"Arbitrary Origin '{snapshot.sent_origin}' reflected in "
                "Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true"
            ),
        )
    if acao == "*" or acao_lower == "null" or acao_lower == probe_origin:
        return catalog.create_finding(
            "CLNT-CORS",
            status="fail",
            evidence=f"Permissive Access-Control-Allow-Origin policy: '{acao}'",
        )

    return catalog.create_finding(
        "CLNT-CORS",
        status="pass",
        evidence=f"Access-Control-Allow-Origin restricted to explicit origin: '{acao}'",
    )


def evaluate_header_checks(
    snapshot: PassiveTargetSnapshot,
    catalog: TechnicalCWECatalog,
    *,
    min_hsts_max_age: int | None = None,
) -> list[Finding]:
    """Run all 8 passive HTTP security header and banner checks."""
    eff_min_hsts = (
        min_hsts_max_age
        if min_hsts_max_age is not None
        else load_settings().baseline.min_hsts_max_age
    )
    return [
        _check_server_banner(snapshot, catalog),
        _check_tech_headers(snapshot, catalog),
        _check_hsts(snapshot, catalog, eff_min_hsts),
        _check_csp(snapshot, catalog),
        _check_clickjacking(snapshot, catalog),
        _check_mime_sniff(snapshot, catalog),
        _check_referrer_policy(snapshot, catalog),
        _check_cors(snapshot, catalog),
    ]
