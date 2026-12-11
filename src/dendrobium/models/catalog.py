"""Centralized Technical Check-to-WSTG/CWE catalog loader and lookup API."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
import json
from pathlib import Path
from typing import Any

from dendrobium.models.scan import (
    Finding,
    FindingSource,
    FindingStatus,
    ScanMode,
    SeverityLevel,
)


@dataclass(frozen=True)
class CWEDefinition:
    """Canonical MITRE CWE metadata entry with hierarchy and WSTG links."""

    cwe_id: str
    name: str
    kind: str
    status: str
    parents: tuple[str, ...] = ()
    wstg_ids: tuple[str, ...] = ()
    critical_eligible: bool = False


@dataclass(frozen=True)
class TechnicalCheck:
    """Curated native baseline check definition linking check_id to WSTG and CWE."""

    check_id: str
    module: str
    scan_scope: ScanMode
    wstg_id: str
    wstg_name: str
    wstg_category: str
    cwe_id: str
    title: str
    default_severity: SeverityLevel
    default_remediation: str
    escalations: tuple[tuple[str, SeverityLevel], ...] = ()
    zap_alert_ids: tuple[str, ...] = ()

    def resolve_severity(self, escalation: str | None = None) -> SeverityLevel:
        """Return escalated severity when condition matches, else default_severity."""
        if escalation is not None:
            for condition, sev in self.escalations:
                if condition == escalation:
                    return sev
            raise ValueError(f"Unknown escalation '{escalation}' for check '{self.check_id}'")
        return self.default_severity


@dataclass(frozen=True)
class ZapRuleDefinition:
    """Compiled OWASP ZAP alert rule metadata mapped to CWE, WSTG, and severity."""

    alert_ref: str
    plugin_id: str
    name: str
    scan_type: str
    status: str
    zap_risk: str
    severity: SeverityLevel
    cwe_id: str
    wstg_ids: tuple[str, ...] = ()
    owasp_top10_2021: tuple[str, ...] = ()
    critical_eligible: bool = False


def _parse_technical_checks(
    raw_items: list[dict[str, Any]],
    default_scope: ScanMode,
) -> list[TechnicalCheck]:
    return [
        TechnicalCheck(
            check_id=str(item["check_id"]),
            module=str(item.get("module", "")),
            scan_scope=item.get("scan_scope", default_scope),
            wstg_id=str(item["wstg_id"]),
            wstg_name=str(item.get("wstg_name", "")),
            wstg_category=str(item["wstg_category"]),
            cwe_id=str(item["cwe_id"]),
            title=str(item["title"]),
            default_severity=item["default_severity"],
            default_remediation=str(item["default_remediation"]),
            escalations=tuple(
                (str(esc["condition"]), esc["severity"]) for esc in item.get("escalations", [])
            ),
            zap_alert_ids=tuple(
                str(pid) for pid in item.get("zap_alert_ids", item.get("zap_plugin_ids", []))
            ),
        )
        for item in raw_items
    ]


class TechnicalCWECatalog:
    """In-memory index over technical_cwe_db.json for baseline and ZAP normalizer lookups."""

    def __init__(
        self,
        schema_version: str,
        wstg_tests: dict[str, str],
        severity_model: dict[str, Any],
        cwe_definitions: dict[str, CWEDefinition],
        native_checks: list[TechnicalCheck],
        zap_rules: list[ZapRuleDefinition],
        active_checks: list[TechnicalCheck] | None = None,
        nmap_checks: list[TechnicalCheck] | None = None,
    ) -> None:
        self.schema_version = schema_version
        self._wstg_tests: dict[str, str] = dict(wstg_tests)
        self._severity_model: dict[str, Any] = dict(severity_model)
        self._cwe_by_id: dict[str, CWEDefinition] = dict(cwe_definitions)
        self._native_checks: tuple[TechnicalCheck, ...] = tuple(native_checks)
        self._active_checks: tuple[TechnicalCheck, ...] = tuple(active_checks or ())
        self._nmap_checks: tuple[TechnicalCheck, ...] = tuple(nmap_checks or ())
        self._checks_by_id: dict[str, TechnicalCheck] = {}
        self._native_by_zap_plugin: dict[str, TechnicalCheck] = {}
        self._zap_by_ref: dict[str, ZapRuleDefinition] = {}
        self._zap_by_plugin: dict[str, list[ZapRuleDefinition]] = {}

        for check in (*self._native_checks, *self._active_checks, *self._nmap_checks):
            if check.check_id in self._checks_by_id:
                raise ValueError(f"Duplicate check_id in catalog: {check.check_id}")
            if check.cwe_id not in self._cwe_by_id:
                raise ValueError(
                    f"Check '{check.check_id}' references undefined CWE '{check.cwe_id}'"
                )
            self._checks_by_id[check.check_id] = check

        for check in self._native_checks:
            for plugin_id in check.zap_alert_ids:
                if plugin_id in self._native_by_zap_plugin:
                    existing = self._native_by_zap_plugin[plugin_id].check_id
                    raise ValueError(
                        f"Duplicate ZAP alert ID '{plugin_id}' in '{check.check_id}' and '{existing}'"
                    )
                self._native_by_zap_plugin[plugin_id] = check

        for rule in zap_rules:
            self._zap_by_ref[rule.alert_ref] = rule
            self._zap_by_plugin.setdefault(rule.plugin_id, []).append(rule)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> TechnicalCWECatalog:
        cwe_defs = {
            cwe_id: CWEDefinition(
                cwe_id=cwe_id,
                name=str(meta["name"]),
                kind=str(meta.get("type", "weakness")),
                status=str(meta.get("status", "")),
                parents=tuple(str(p) for p in meta.get("parents", [])),
                wstg_ids=tuple(str(w) for w in meta.get("wstg_ids", [])),
                critical_eligible=bool(meta.get("critical_eligible", False)),
            )
            for cwe_id, meta in raw.get("cwe_catalog", {}).items()
        }
        native_checks = _parse_technical_checks(
            raw.get("native_checks", raw.get("checks", [])),
            default_scope="baseline",
        )
        active_checks = _parse_technical_checks(
            raw.get("active_checks", []),
            default_scope="full",
        )
        nmap_checks = _parse_technical_checks(
            raw.get("nmap_checks", []),
            default_scope="baseline",
        )
        zap_rules = [
            ZapRuleDefinition(
                alert_ref=str(r["alert_ref"]),
                plugin_id=str(r["plugin_id"]),
                name=str(r["name"]),
                scan_type=str(r["scan_type"]),
                status=str(r["status"]),
                zap_risk=str(r["zap_risk"]),
                severity=r["severity"],
                cwe_id=str(r["cwe_id"]),
                wstg_ids=tuple(str(w) for w in r.get("wstg_ids", [])),
                owasp_top10_2021=tuple(str(t) for t in r.get("owasp_top10_2021", [])),
                critical_eligible=bool(r.get("critical_eligible", False)),
            )
            for r in raw.get("zap_rules", [])
        ]
        wstg_tests = {str(k): str(v) for k, v in raw.get("wstg", {}).get("tests", {}).items()}
        return cls(
            schema_version=str(raw.get("schema_version", "2.0")),
            wstg_tests=wstg_tests,
            severity_model=raw.get("severity_model", {}),
            cwe_definitions=cwe_defs,
            native_checks=native_checks,
            zap_rules=zap_rules,
            active_checks=active_checks,
            nmap_checks=nmap_checks,
        )

    @property
    def native_checks(self) -> tuple[TechnicalCheck, ...]:
        return self._native_checks

    @property
    def active_checks(self) -> tuple[TechnicalCheck, ...]:
        return self._active_checks

    @property
    def nmap_checks(self) -> tuple[TechnicalCheck, ...]:
        return self._nmap_checks

    @property
    def all_checks(self) -> tuple[TechnicalCheck, ...]:
        return self._native_checks + self._active_checks + self._nmap_checks

    @property
    def zap_rules(self) -> tuple[ZapRuleDefinition, ...]:
        return tuple(self._zap_by_ref.values())

    @property
    def all_cwe_ids(self) -> tuple[str, ...]:
        return tuple(self._cwe_by_id.keys())

    @property
    def wstg_tests(self) -> dict[str, str]:
        return dict(self._wstg_tests)

    def get_check(self, check_id: str) -> TechnicalCheck:
        """Retrieve a native TechnicalCheck by check_id or raise KeyError."""
        try:
            return self._checks_by_id[check_id]
        except KeyError as exc:
            raise KeyError(f"Unknown technical check_id: {check_id}") from exc

    def get_by_zap_plugin(self, plugin_id: str | int) -> TechnicalCheck | None:
        """Lookup a native baseline TechnicalCheck equivalent to a ZAP plugin ID."""
        key = str(plugin_id).strip().split("-", 1)[0]
        return self._native_by_zap_plugin.get(key)

    def get_zap_rule(self, alert_ref_or_plugin: str | int) -> ZapRuleDefinition | None:
        """Lookup compiled ZAP rule metadata by alertRef ('10035-1') or pluginId ('40018')."""
        key = str(alert_ref_or_plugin).strip()
        if key in self._zap_by_ref:
            return self._zap_by_ref[key]
        base = key.split("-", 1)[0]
        matches = self._zap_by_plugin.get(base)
        return matches[0] if matches else None

    def get_cwe(self, cwe_id: str | int) -> CWEDefinition | None:
        """Lookup a CWEDefinition by 'CWE-79' or numeric '79'."""
        normalized = normalize_cwe_id(cwe_id)
        if normalized is None:
            return None
        return self._cwe_by_id.get(normalized)

    def resolve_wstg_for_cwe(self, cwe_id: str | int | None, default: str = "WSTG-INFO-02") -> str:
        """Resolve a WSTG v4.2 test ID for a CWE, walking parent CWEs if needed."""
        normalized = normalize_cwe_id(cwe_id)
        if normalized is None or normalized not in self._cwe_by_id:
            return default
        seen = {normalized}
        queue: deque[str] = deque([normalized])
        while queue:
            cid = queue.popleft()
            entry = self._cwe_by_id.get(cid)
            if entry is None:
                continue
            if entry.wstg_ids:
                return entry.wstg_ids[0]
            for parent in entry.parents:
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)
        return default

    def resolve_zap_severity(
        self,
        zap_risk: str,
        *,
        confidence: str | None = None,
        cwe_id: str | int | None = None,
    ) -> SeverityLevel:
        """Map ZAP risk to Dendrobium severity and apply critical RCE/SQLi promotion."""
        risk_map: dict[str, SeverityLevel] = self._severity_model.get(
            "zap_risk_map",
            {
                "Info": "info",
                "Informational": "info",
                "Low": "low",
                "Medium": "medium",
                "High": "high",
            },
        )
        clean_risk = zap_risk.strip()
        base_sev: SeverityLevel = risk_map.get(clean_risk, "info")

        promo = self._severity_model.get("critical_promotion")
        if not promo or clean_risk != promo.get("required_zap_risk", "High"):
            return base_sev

        cwe_entry = self.get_cwe(cwe_id) if cwe_id is not None else None
        if cwe_entry is None or not cwe_entry.critical_eligible:
            return base_sev

        order: list[str] = list(promo.get("confidence_order", []))
        min_conf = str(promo.get("min_confidence", "Medium"))
        if confidence is not None and order and min_conf in order:
            clean_conf = confidence.strip()
            if clean_conf in order and order.index(clean_conf) >= order.index(min_conf):
                return "critical"
        return base_sev

    def get_checks_for_mode(self, mode: ScanMode) -> tuple[TechnicalCheck, ...]:
        """Return checks covered for a scan mode ('baseline' or 'full')."""
        if mode == "baseline":
            return self._native_checks
        if mode == "full":
            return self._native_checks + self._active_checks
        raise ValueError(f"Unsupported scan mode: {mode}")

    def get_wstg_ids_for_mode(self, mode: ScanMode) -> list[str]:
        """Return ordered unique WSTG IDs covered by 'baseline' or 'full' mode."""
        seen: dict[str, None] = {}
        for chk in self._native_checks:
            seen.setdefault(chk.wstg_id, None)
        if mode == "full":
            for chk in self._active_checks:
                seen.setdefault(chk.wstg_id, None)
            for rule in self._zap_by_ref.values():
                for wid in rule.wstg_ids:
                    seen.setdefault(wid, None)
        elif mode != "baseline":
            raise ValueError(f"Unsupported scan mode: {mode}")
        return list(seen.keys())

    def create_finding(
        self,
        check_id: str,
        *,
        status: FindingStatus,
        evidence: str,
        escalation: str | None = None,
        severity: SeverityLevel | None = None,
        remediation: str | None = None,
        title: str | None = None,
        source: FindingSource = "native",
    ) -> Finding:
        """Construct a normalized Finding populated from the catalog entry for check_id."""
        chk = self.get_check(check_id)
        resolved_severity = severity if severity is not None else chk.resolve_severity(escalation)
        return Finding(
            check_id=chk.check_id,
            wstg_id=chk.wstg_id,
            cwe_id=chk.cwe_id,
            title=title if title is not None else chk.title,
            status=status,
            severity=resolved_severity,
            source=source,
            evidence=evidence,
            remediation=remediation if remediation is not None else chk.default_remediation,
        )


def normalize_cwe_id(raw_cwe: str | int | None) -> str | None:
    """Normalize raw CWE strings ('79', 'CWE-79', 'cwe-79') into canonical 'CWE-<num>'."""
    if raw_cwe is None:
        return None
    text = str(raw_cwe).strip().upper()
    if not text or text in {"-1", "0", "NONE", "N/A"}:
        return None
    if text.startswith("CWE-"):
        digits = text[4:]
    else:
        digits = text
    if not digits.isdigit() or int(digits) <= 0:
        return None
    return f"CWE-{int(digits)}"


@lru_cache(maxsize=1)
def load_catalog(custom_path: Path | None = None) -> TechnicalCWECatalog:
    """Load and validate the Technical-to-CWE database from package data or custom_path."""
    if custom_path is not None:
        raw = json.loads(custom_path.read_text(encoding="utf-8"))
        return TechnicalCWECatalog.from_dict(raw)

    db_resource = resources.files("dendrobium.models").joinpath("data/technical_cwe_db.json")
    raw = json.loads(db_resource.read_text(encoding="utf-8"))
    return TechnicalCWECatalog.from_dict(raw)
