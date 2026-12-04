"""TLS protocol, cipher, and certificate configuration checks (WSTG-CRYP)."""

from __future__ import annotations

import re

from dendrobium.models.catalog import TechnicalCWECatalog
from dendrobium.models.scan import Finding
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot

_DEPRECATED_PROTOCOLS: frozenset[str] = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
_WEAK_CIPHER_RE = re.compile(
    r"(?:^|[-_])(NULL|EXPORT|EXP|RC4|ARC4|3DES|DES|MD5|ANON|ADH|AECDH)(?:$|[-_])",
    re.IGNORECASE,
)


def _check_cleartext_http(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    if snapshot.is_final_https:
        if snapshot.requested_url.lower().startswith("http://"):
            evidence = f"HTTP request redirected to HTTPS: {snapshot.final_url}"
        else:
            evidence = f"Response served over encrypted HTTPS: {snapshot.final_url}"
        return catalog.create_finding(
            "CRYP-CLEARTEXT-HTTP",
            status="pass",
            evidence=evidence,
        )
    return catalog.create_finding(
        "CRYP-CLEARTEXT-HTTP",
        status="fail",
        evidence=f"Target served over unencrypted HTTP without HTTPS redirect: {snapshot.final_url}",
    )


def _check_weak_tls_protocol(
    snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog
) -> Finding:
    tls = snapshot.tls_info
    if tls is None:
        return catalog.create_finding(
            "CRYP-WEAK-TLS-PROTOCOL",
            status="not_applicable",
            evidence="No HTTPS/TLS endpoint negotiated (target served over plain HTTP)",
        )
    proto = tls.protocol_version
    if proto in _DEPRECATED_PROTOCOLS or tls.legacy_protocols_accepted:
        accepted_list = list(
            dict.fromkeys(
                ([proto] if proto in _DEPRECATED_PROTOCOLS else [])
                + list(tls.legacy_protocols_accepted)
            )
        )
        return catalog.create_finding(
            "CRYP-WEAK-TLS-PROTOCOL",
            status="fail",
            evidence="Deprecated TLS protocol(s) supported: " + ", ".join(accepted_list),
        )
    if proto is None:
        return catalog.create_finding(
            "CRYP-WEAK-TLS-PROTOCOL",
            status="fail",
            evidence="Unable to negotiate TLSv1.2 or TLSv1.3 with endpoint",
        )
    return catalog.create_finding(
        "CRYP-WEAK-TLS-PROTOCOL",
        status="pass",
        evidence=f"Negotiated modern TLS protocol {proto} with legacy TLS 1.0/1.1 rejected",
    )


def _check_weak_cipher(snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog) -> Finding:
    tls = snapshot.tls_info
    if tls is None or tls.cipher_name is None:
        return catalog.create_finding(
            "CRYP-WEAK-CIPHER",
            status="not_applicable",
            evidence="No TLS cipher suite negotiated",
        )
    bits = tls.cipher_bits
    if _WEAK_CIPHER_RE.search(tls.cipher_name) or (bits is not None and bits < 128):
        bit_label = f" ({bits}-bit)" if bits is not None else ""
        return catalog.create_finding(
            "CRYP-WEAK-CIPHER",
            status="fail",
            evidence=f"Weak TLS cipher suite negotiated: {tls.cipher_name}{bit_label}",
        )
    bit_label = f" ({bits}-bit)" if bits is not None else ""
    return catalog.create_finding(
        "CRYP-WEAK-CIPHER",
        status="pass",
        evidence=f"Strong TLS cipher suite negotiated: {tls.cipher_name}{bit_label}",
    )


def _check_cert_validation(
    snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog
) -> Finding:
    tls = snapshot.tls_info
    if tls is None:
        return catalog.create_finding(
            "CRYP-CERT-VALIDATION",
            status="not_applicable",
            evidence="No TLS certificate presented (target served over plain HTTP)",
        )
    if not tls.cert_valid:
        reason = tls.cert_error or "untrusted, self-signed, expired, or mismatched certificate"
        return catalog.create_finding(
            "CRYP-CERT-VALIDATION",
            status="fail",
            evidence=f"TLS certificate validation failed on {tls.host}:{tls.port}: {reason}",
        )
    expiry_suffix = f" (notAfter: {tls.cert_not_after})" if tls.cert_not_after else ""
    return catalog.create_finding(
        "CRYP-CERT-VALIDATION",
        status="pass",
        evidence=f"Valid trusted TLS certificate verified for {tls.host}{expiry_suffix}",
    )


def evaluate_tls_checks(
    snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog
) -> list[Finding]:
    """Run all 4 passive transport encryption and TLS configuration checks."""
    return [
        _check_cleartext_http(snapshot, catalog),
        _check_weak_tls_protocol(snapshot, catalog),
        _check_weak_cipher(snapshot, catalog),
        _check_cert_validation(snapshot, catalog),
    ]
