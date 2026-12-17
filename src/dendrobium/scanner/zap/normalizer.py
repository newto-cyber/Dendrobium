"""Normalizer converting raw OWASP ZAP alerts into CWE-normalized Findings."""

from __future__ import annotations

from collections.abc import Iterable
import html
import re
from typing import Any

from dendrobium.models.catalog import (
    TechnicalCWECatalog,
    load_catalog,
    normalize_cwe_id,
)
from dendrobium.models.scan import Finding, FindingStatus, SeverityLevel

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_RISKCODE_MAP: dict[str, str] = {
    "0": "Informational",
    "1": "Low",
    "2": "Medium",
    "3": "High",
}
_SEVERITY_RANK: dict[SeverityLevel, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _clean_text(raw: Any) -> str:
    """Strip HTML tags, unescape HTML entities, and collapse whitespace."""
    if raw is None:
        return ""
    stripped = _HTML_TAG_RE.sub(" ", str(raw))
    unescaped = html.unescape(stripped)
    return _WHITESPACE_RE.sub(" ", unescaped).strip()


def _extract_zap_risk_and_confidence(raw_alert: dict[str, Any]) -> tuple[str, str]:
    risk = str(raw_alert.get("risk") or "").strip()
    if not risk and raw_alert.get("riskcode") is not None:
        risk = _RISKCODE_MAP.get(str(raw_alert["riskcode"]).strip(), "")
    confidence = str(raw_alert.get("confidence") or "").strip()
    if not confidence and raw_alert.get("riskdesc"):
        desc = str(raw_alert["riskdesc"])
        if "(" in desc and desc.endswith(")"):
            confidence = desc.rsplit("(", 1)[1][:-1].strip()
    return risk or "Informational", confidence or "Medium"


def _extract_wstg_from_tags(raw_tags: Any, valid_wstg: dict[str, str]) -> str | None:
    keys: list[str] = []
    if isinstance(raw_tags, dict):
        keys = [str(k) for k in raw_tags]
    elif isinstance(raw_tags, list):
        keys = [str(k) for k in raw_tags]
    for tag in sorted(keys):
        if tag.startswith("WSTG-v42-"):
            candidate = "WSTG-" + tag[len("WSTG-v42-") :]
            if not valid_wstg or candidate in valid_wstg:
                return candidate
    return None


def _format_instance_evidence(raw_alert: dict[str, Any]) -> str:
    method = str(raw_alert.get("method") or "GET").strip().upper()
    url = str(raw_alert.get("url") or raw_alert.get("uri") or "").strip()
    param = str(raw_alert.get("param") or "").strip()
    snippet = _clean_text(raw_alert.get("evidence"))

    parts: list[str] = []
    if url:
        parts.append(f"{method} {url}")
    if param:
        parts.append(f"param={param}")
    if snippet:
        short_snip = snippet if len(snippet) <= 80 else snippet[:77] + "..."
        parts.append(f"match='{short_snip}'")
    return " | ".join(parts) if parts else "Reported by OWASP ZAP"


def normalize_zap_alerts(
    raw_alerts: Iterable[dict[str, Any]],
    *,
    catalog: TechnicalCWECatalog | None = None,
    deduplicate_native: bool = True,
    include_clean_active_passes: bool = True,
    executed_zap_plugins: Iterable[str] | None = None,
) -> list[Finding]:
    """Normalize raw OWASP ZAP alerts into deduplicated, CWE-tagged Findings."""
    active_catalog = catalog if catalog is not None else load_catalog()
    valid_wstg = active_catalog.wstg_tests

    grouped: dict[tuple[str, str], dict[str, Any]] = {}

    for raw in raw_alerts:
        if not isinstance(raw, dict):
            continue
        risk_label, confidence = _extract_zap_risk_and_confidence(raw)
        if confidence.lower() == "false positive":
            continue

        alert_ref = str(
            raw.get("alertRef") or raw.get("pluginId") or raw.get("pluginid") or ""
        ).strip()
        if deduplicate_native and alert_ref and active_catalog.get_by_zap_plugin(alert_ref):
            continue

        rule_def = active_catalog.get_zap_rule(alert_ref) if alert_ref else None
        raw_cwe = normalize_cwe_id(raw.get("cweid") or raw.get("cwe"))
        if raw_cwe is None and rule_def is not None:
            raw_cwe = normalize_cwe_id(rule_def.cwe_id)
        cwe_id = active_catalog.canonicalize_cwe(raw_cwe) if raw_cwe is not None else None

        severity = active_catalog.resolve_zap_severity(
            risk_label,
            confidence=confidence,
            cwe_id=cwe_id,
        )
        if cwe_id is None:
            if severity == "info":
                continue
            cwe_id = "UNMAPPED"

        wstg_id = _extract_wstg_from_tags(raw.get("tags"), valid_wstg)
        if wstg_id is None and rule_def is not None and rule_def.wstg_ids:
            wstg_id = rule_def.wstg_ids[0]
        if wstg_id is None:
            wstg_id = (
                active_catalog.resolve_wstg_for_cwe(cwe_id)
                if cwe_id != "UNMAPPED"
                else "WSTG-INFO-02"
            )

        if (
            deduplicate_native
            and rule_def is not None
            and rule_def.scan_type == "passive"
            and cwe_id != "UNMAPPED"
            and active_catalog.get_native_by_wstg_cwe(wstg_id, cwe_id) is not None
        ):
            continue

        title = (
            _clean_text(raw.get("name") or raw.get("alert"))
            or (rule_def.name if rule_def is not None else "")
            or f"OWASP ZAP Alert {alert_ref or cwe_id}"
        )
        remediation = (
            _clean_text(raw.get("solution"))
            or "Review OWASP ZAP alert details and remediate the affected endpoint."
        )

        # Support both flat per-instance alerts and nested `instances` arrays
        nested_instances = raw.get("instances")
        if isinstance(nested_instances, list) and nested_instances:
            inst_evidences = [
                _format_instance_evidence(inst)
                for inst in nested_instances
                if isinstance(inst, dict)
            ]
        else:
            inst_evidences = [_format_instance_evidence(raw)]

        group_id = alert_ref or title
        group_key = (group_id, cwe_id)
        bucket = grouped.get(group_key)
        if bucket is None:
            grouped[group_key] = {
                "check_id": f"ZAP-{alert_ref}" if alert_ref else None,
                "wstg_id": wstg_id,
                "cwe_id": cwe_id,
                "title": title,
                "severity": severity,
                "remediation": remediation,
                "evidences": list(dict.fromkeys(inst_evidences)),
            }
        else:
            if _SEVERITY_RANK[severity] > _SEVERITY_RANK[bucket["severity"]]:
                bucket["severity"] = severity
            for ev in inst_evidences:
                if ev not in bucket["evidences"]:
                    bucket["evidences"].append(ev)

    findings: list[Finding] = []
    failed_cwes: set[str] = set()

    for bucket in grouped.values():
        sev: SeverityLevel = bucket["severity"]
        status: FindingStatus = "info" if sev == "info" else "fail"
        if status == "fail" and bucket["cwe_id"] != "UNMAPPED":
            failed_cwes.add(bucket["cwe_id"])

        ev_list: list[str] = bucket["evidences"]
        shown = ev_list[:2]
        extra = len(ev_list) - len(shown)
        evidence_str = "; ".join(shown)
        if extra > 0:
            evidence_str += f" [+{extra} more instance(s)]"

        findings.append(
            Finding(
                check_id=bucket["check_id"],
                wstg_id=bucket["wstg_id"],
                cwe_id=bucket["cwe_id"],
                title=bucket["title"],
                status=status,
                severity=sev,
                source="zap",
                evidence=evidence_str,
                remediation=bucket["remediation"],
            )
        )

    if include_clean_active_passes:
        enabled_set = (
            {str(p).strip() for p in executed_zap_plugins} if executed_zap_plugins else set()
        )
        enabled_rule_cwes = (
            {
                rule.cwe_id
                for rule in active_catalog.zap_rules
                if rule.plugin_id in enabled_set or rule.alert_ref in enabled_set
            }
            if enabled_set
            else None
        )
        for spec in active_catalog.active_checks:
            if enabled_rule_cwes is not None and not any(
                active_catalog.is_descendant_of(rcwe, spec.cwe_id) for rcwe in enabled_rule_cwes
            ):
                continue
            violated = any(
                active_catalog.is_descendant_of(fcwe, spec.cwe_id) for fcwe in failed_cwes
            )
            if not violated:
                findings.append(
                    active_catalog.create_finding(
                        spec.check_id,
                        status="pass",
                        source="zap",
                        evidence=(
                            "OWASP ZAP Spider and Active Scan completed with 0 "
                            f"alerts for {spec.cwe_id} ({spec.wstg_id})"
                        ),
                    )
                )

    return findings
