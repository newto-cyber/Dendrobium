"""Normalize Nmap XML results into Dendrobium Finding objects."""

from __future__ import annotations

import re

from dendrobium.models.catalog import TechnicalCWECatalog
from dendrobium.models.scan import Finding
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot
from dendrobium.scanner.nmap.client import NmapScanResult

DEPRECATED_TLS_PROTOCOLS: frozenset[str] = frozenset(
    {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
)
WEAK_STRENGTH_GRADES: frozenset[str] = frozenset({"C", "D", "E", "F"})
_WEAK_CIPHER_RE = re.compile(
    r"(?:^|[-_])(NULL|EXPORT|EXP|RC4|ARC4|3DES|DES|MD5|ANON|ADH|AECDH)(?:$|[-_])",
    re.IGNORECASE,
)
RISKY_HTTP_METHODS: frozenset[str] = frozenset(
    {
        "TRACE",
        "TRACK",
        "PUT",
        "DELETE",
        "CONNECT",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    }
)


def _upgrade_weak_tls_protocol(
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    if not snapshot.is_final_https or not nmap_result.tls.ssl_enum_ran:
        return None
    if not nmap_result.tls.protocols:
        return None

    deprecated: list[str] = []
    for proto in nmap_result.tls.protocols:
        if proto in DEPRECATED_TLS_PROTOCOLS and proto not in deprecated:
            deprecated.append(proto)

    if snapshot.tls_info is not None:
        native_proto = snapshot.tls_info.protocol_version
        if native_proto in DEPRECATED_TLS_PROTOCOLS and native_proto not in deprecated:
            deprecated.append(native_proto)
        for legacy in snapshot.tls_info.legacy_protocols_accepted:
            if legacy not in deprecated:
                deprecated.append(legacy)

    if deprecated:
        return catalog.create_finding(
            "CRYP-WEAK-TLS-PROTOCOL",
            status="fail",
            source="nmap",
            evidence=(
                "Deprecated TLS/SSL protocol(s) accepted (enumerated by Nmap): "
                + ", ".join(deprecated)
            ),
        )

    return catalog.create_finding(
        "CRYP-WEAK-TLS-PROTOCOL",
        status="pass",
        source="nmap",
        evidence=(
            "Nmap ssl-enum-ciphers verified modern protocol(s) only: "
            + ", ".join(nmap_result.tls.protocols)
        ),
    )


def _upgrade_weak_cipher(
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    if not snapshot.is_final_https or not nmap_result.tls.ssl_enum_ran:
        return None
    ciphers = nmap_result.tls.ciphers
    if not ciphers:
        return None

    weak_labels: list[str] = []
    for cipher in ciphers:
        grade = cipher.strength.upper()
        if _WEAK_CIPHER_RE.search(cipher.name) or grade in WEAK_STRENGTH_GRADES:
            label = f"{cipher.protocol}:{cipher.name} (grade {grade})"
            if label not in weak_labels:
                weak_labels.append(label)

    if snapshot.tls_info is not None and snapshot.tls_info.cipher_name:
        native_name = snapshot.tls_info.cipher_name
        native_bits = snapshot.tls_info.cipher_bits
        if _WEAK_CIPHER_RE.search(native_name) or (native_bits is not None and native_bits < 128):
            native_label = f"negotiated {native_name}"
            if native_label not in weak_labels:
                weak_labels.append(native_label)

    if weak_labels:
        preview = "; ".join(weak_labels[:6])
        if len(weak_labels) > 6:
            preview += f"; +{len(weak_labels) - 6} more"
        return catalog.create_finding(
            "CRYP-WEAK-CIPHER",
            status="fail",
            source="nmap",
            evidence=f"Weak TLS cipher suite(s) accepted (Nmap ssl-enum-ciphers): {preview}",
        )

    strength_suffix = (
        f"; least strength grade: {nmap_result.tls.least_strength}"
        if nmap_result.tls.least_strength
        else ""
    )
    return catalog.create_finding(
        "CRYP-WEAK-CIPHER",
        status="pass",
        source="nmap",
        evidence=(
            f"All {len(ciphers)} cipher suite(s) enumerated by Nmap use strong cryptography"
            f"{strength_suffix}"
        ),
    )


def _upgrade_cert_validation(
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    if not snapshot.is_final_https or not nmap_result.tls.ssl_cert_ran:
        return None

    tls = nmap_result.tls
    issues: list[str] = []

    if snapshot.tls_info is not None and not snapshot.tls_info.cert_valid:
        reason = (
            snapshot.tls_info.cert_error
            or "untrusted, self-signed, expired, or mismatched certificate"
        )
        issues.append(reason)

    if tls.cert_sig_algo:
        sig_lower = tls.cert_sig_algo.lower()
        if "md5" in sig_lower or "sha1" in sig_lower or "sha-1" in sig_lower:
            issues.append(f"weak certificate signature algorithm '{tls.cert_sig_algo}'")

    if tls.cert_pubkey_bits is not None:
        pk_type = (tls.cert_pubkey_type or "").lower()
        if pk_type in {"rsa", "dsa", ""} and tls.cert_pubkey_bits < 2048:
            issues.append(
                f"weak {(tls.cert_pubkey_type or 'RSA').upper()} key size "
                f"({tls.cert_pubkey_bits}-bit < 2048-bit)"
            )
        elif pk_type in {"ec", "ecdsa"} and tls.cert_pubkey_bits < 256:
            issues.append(f"weak EC key size ({tls.cert_pubkey_bits}-bit < 256-bit)")

    details: list[str] = []
    if tls.cert_subject_cn:
        details.append(f"CN={tls.cert_subject_cn}")
    if tls.cert_pubkey_type and tls.cert_pubkey_bits is not None:
        details.append(f"{tls.cert_pubkey_type.upper()}-{tls.cert_pubkey_bits}")
    if tls.cert_sig_algo:
        details.append(f"sig={tls.cert_sig_algo}")
    if tls.cert_not_after:
        details.append(f"notAfter={tls.cert_not_after}")
    elif snapshot.tls_info is not None and snapshot.tls_info.cert_not_after:
        details.append(f"notAfter={snapshot.tls_info.cert_not_after}")

    detail_suffix = f" ({', '.join(details)})" if details else ""

    if issues:
        return catalog.create_finding(
            "CRYP-CERT-VALIDATION",
            status="fail",
            source="nmap",
            evidence=(
                f"TLS certificate validation issue(s) on {nmap_result.host}:{nmap_result.target_port}: "
                + "; ".join(issues)
                + detail_suffix
            ),
        )

    return catalog.create_finding(
        "CRYP-CERT-VALIDATION",
        status="pass",
        source="nmap",
        evidence=f"Valid trusted TLS certificate verified for {nmap_result.host}{detail_suffix}",
    )


def _evaluate_dh_params(
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    if not snapshot.is_final_https:
        return catalog.create_finding(
            "CRYP-WEAK-DH-PARAMS",
            status="not_applicable",
            source="nmap",
            evidence="No HTTPS/TLS endpoint negotiated (target served over plain HTTP)",
        )
    tls = nmap_result.tls
    if tls.dh_vulnerable:
        detail = "; ".join(tls.dh_details) if tls.dh_details else "Weak DH parameters reported"
        return catalog.create_finding(
            "CRYP-WEAK-DH-PARAMS",
            status="fail",
            source="nmap",
            evidence=f"Nmap ssl-dh-params reported vulnerability: {detail}",
        )
    if tls.dh_script_ran or "ssl-dh-params" in nmap_result.configured_scripts:
        return catalog.create_finding(
            "CRYP-WEAK-DH-PARAMS",
            status="pass",
            source="nmap",
            evidence="Nmap ssl-dh-params reported no weak Diffie-Hellman parameters",
        )
    return None


def _evaluate_http_methods(
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    hm = nmap_result.http_methods
    if not hm.checked:
        return None

    risky_ordered: list[str] = list(hm.risky_methods)
    for method in hm.supported_methods:
        upper = method.upper()
        if upper in RISKY_HTTP_METHODS and upper not in risky_ordered:
            risky_ordered.append(upper)

    supported_str = ", ".join(hm.supported_methods) if hm.supported_methods else "none advertised"
    if risky_ordered:
        return catalog.create_finding(
            "CONF-HTTP-METHODS",
            status="fail",
            source="nmap",
            evidence=(
                f"Risky HTTP method(s) enabled ({', '.join(risky_ordered)}); "
                f"supported: {supported_str}"
            ),
        )
    return catalog.create_finding(
        "CONF-HTTP-METHODS",
        status="pass",
        source="nmap",
        evidence=f"No risky HTTP methods enabled; supported: {supported_str}",
    )


def _evaluate_exposed_http_port(
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> Finding | None:
    if not snapshot.is_final_https:
        return catalog.create_finding(
            "CRYP-EXPOSED-HTTP-PORT",
            status="not_applicable",
            source="nmap",
            evidence="Target primary endpoint is served over plain HTTP; see CRYP-CLEARTEXT-HTTP",
        )
    port80 = nmap_result.ports.get(80)
    if port80 is None:
        return None

    if port80.state == "open":
        if snapshot.requested_url.lower().startswith("http://"):
            return catalog.create_finding(
                "CRYP-EXPOSED-HTTP-PORT",
                status="pass",
                source="nmap",
                evidence="TCP port 80 is open and redirects HTTP traffic to HTTPS",
            )
        return catalog.create_finding(
            "CRYP-EXPOSED-HTTP-PORT",
            status="fail",
            source="nmap",
            evidence=(
                "TCP port 80 (HTTP) is open alongside HTTPS without a verified "
                "HTTP-to-HTTPS redirect"
            ),
        )

    return catalog.create_finding(
        "CRYP-EXPOSED-HTTP-PORT",
        status="pass",
        source="nmap",
        evidence=f"TCP port 80 is not open alongside HTTPS (state: {port80.state})",
    )


def apply_nmap_results(
    baseline_findings: list[Finding],
    snapshot: PassiveTargetSnapshot,
    nmap_result: NmapScanResult,
    catalog: TechnicalCWECatalog,
) -> list[Finding]:
    """Upgrade TLS baseline findings with deep Nmap evidence and append Nmap-specific checks."""
    upgrades: dict[str, Finding] = {}
    for maybe in (
        _upgrade_weak_tls_protocol(snapshot, nmap_result, catalog),
        _upgrade_weak_cipher(snapshot, nmap_result, catalog),
        _upgrade_cert_validation(snapshot, nmap_result, catalog),
    ):
        if maybe is not None and maybe.check_id is not None:
            upgrades[maybe.check_id] = maybe

    merged: list[Finding] = []
    seen_ids: set[str] = set()
    for finding in baseline_findings:
        if finding.check_id and finding.check_id in upgrades:
            merged.append(upgrades[finding.check_id])
            seen_ids.add(finding.check_id)
        else:
            merged.append(finding)
            if finding.check_id:
                seen_ids.add(finding.check_id)

    for extra in (
        _evaluate_dh_params(snapshot, nmap_result, catalog),
        _evaluate_http_methods(nmap_result, catalog),
        _evaluate_exposed_http_port(snapshot, nmap_result, catalog),
    ):
        if extra is not None and extra.check_id not in seen_ids:
            merged.append(extra)
            if extra.check_id:
                seen_ids.add(extra.check_id)

    return merged
