"""Compliance readiness score evaluator across ASVS, PCI-DSS v4.0, and ISO/IEC 27001."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
import json
from pathlib import Path
from typing import Any, Literal

from dendrobium.models.catalog import TechnicalCWECatalog, load_catalog
from dendrobium.models.scan import Finding, ScanArtifact

FrameworkSelector = Literal["all", "asvs", "pci-dss", "iso27001"]
InternalFrameworkKey = Literal["asvs", "pci_dss", "iso27001"]
ControlStatus = Literal["pass", "fail", "untested"]

_CLI_TO_INTERNAL_FW: dict[str, InternalFrameworkKey] = {
    "asvs": "asvs",
    "pci-dss": "pci_dss",
    "pci_dss": "pci_dss",
    "iso27001": "iso27001",
}
_INTERNAL_TO_CLI_FW: dict[InternalFrameworkKey, str] = {
    "asvs": "asvs",
    "pci_dss": "pci-dss",
    "iso27001": "iso27001",
}
_ORDERED_FRAMEWORKS: tuple[InternalFrameworkKey, ...] = ("asvs", "pci_dss", "iso27001")


@dataclass(frozen=True)
class ControlEvaluation:
    """Compliance evaluation result for a single regulatory/standard control."""

    control_id: str
    description: str
    status: ControlStatus
    weight: int
    min_level: int | None = None
    chapter: str | None = None
    failing_findings: tuple[Finding, ...] = ()
    passing_check_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "control_id": self.control_id,
            "description": self.description,
            "status": self.status,
            "weight": self.weight,
        }
        if self.min_level is not None:
            data["min_level"] = self.min_level
        if self.chapter is not None:
            data["chapter"] = self.chapter
        if self.failing_findings:
            data["failing_cwe_ids"] = sorted({f.cwe_id for f in self.failing_findings})
            data["failing_wstg_ids"] = sorted({f.wstg_id for f in self.failing_findings})
            data["failing_titles"] = [f.title for f in self.failing_findings]
        if self.passing_check_ids:
            data["passing_checks"] = list(self.passing_check_ids)
        return data


@dataclass(frozen=True)
class FrameworkReadiness:
    """Aggregated readiness score and control breakdown for one framework."""

    framework_key: str
    name: str
    version: str
    readiness_score: float | None
    earned_weight: int
    tested_weight: int
    passed_controls: int
    failed_controls: int
    untested_controls: int
    total_controls: int
    controls: tuple[ControlEvaluation, ...] = ()

    @property
    def failed_gaps(self) -> tuple[ControlEvaluation, ...]:
        return tuple(c for c in self.controls if c.status == "fail")

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework_key,
            "name": self.name,
            "version": self.version,
            "readiness_score": self.readiness_score,
            "earned_weight": self.earned_weight,
            "tested_weight": self.tested_weight,
            "passed_controls": self.passed_controls,
            "failed_controls": self.failed_controls,
            "untested_controls": self.untested_controls,
            "total_controls": self.total_controls,
            "gaps": [c.to_dict() for c in self.failed_gaps],
        }


@dataclass(frozen=True)
class ComplianceReport:
    """Overall on-demand compliance evaluation report for a ScanArtifact."""

    scan_id: str
    target: str
    scan_mode: str
    timestamp_utc: str
    framework_filter: str
    overall_readiness_score: float | None
    frameworks: tuple[FrameworkReadiness, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scan_mode": self.scan_mode,
            "timestamp_utc": self.timestamp_utc,
            "framework_filter": self.framework_filter,
            "overall_readiness_score": self.overall_readiness_score,
            "frameworks": [fw.to_dict() for fw in self.frameworks],
        }


@lru_cache(maxsize=1)
def load_mappings(custom_path: Path | None = None) -> dict[str, Any]:
    """Load the static CWE-to-Framework mappings.json dictionary."""
    if custom_path is not None:
        return json.loads(custom_path.read_text(encoding="utf-8"))
    res = resources.files("dendrobium.compliance").joinpath("data/mappings.json")
    return json.loads(res.read_text(encoding="utf-8"))


def _resolve_cwe_controls(
    cwe_id: str,
    fw_key: InternalFrameworkKey,
    cwe_mappings: dict[str, Any],
    catalog: TechnicalCWECatalog,
    max_depth: int,
) -> list[str]:
    related = catalog.iter_related_cwes(cwe_id, max_depth=max_depth)
    member_candidates: list[str] = []
    for candidate_id, relation in related:
        if relation == "member":
            member_candidates.append(candidate_id)
            continue
        mapped = cwe_mappings.get(candidate_id, {}).get(fw_key)
        if mapped:
            return [str(c) for c in mapped]
    if member_candidates:
        aggregated: dict[str, None] = {}
        for member_id in member_candidates:
            for ctrl in cwe_mappings.get(member_id, {}).get(fw_key, []):
                aggregated.setdefault(str(ctrl), None)
        return list(aggregated.keys())
    return []


def _extract_control_meta(raw_ctrl: Any) -> tuple[str, int | None, str | None]:
    if isinstance(raw_ctrl, dict):
        return (
            str(raw_ctrl.get("description", "")),
            int(raw_ctrl["min_level"]) if raw_ctrl.get("min_level") is not None else None,
            str(raw_ctrl["chapter"]) if raw_ctrl.get("chapter") is not None else None,
        )
    return str(raw_ctrl), None, None


def evaluate_compliance(
    artifact: ScanArtifact,
    *,
    framework: FrameworkSelector = "all",
    mappings_data: dict[str, Any] | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ComplianceReport:
    """Evaluate a ScanArtifact against ASVS, PCI-DSS v4.0, and/or ISO/IEC 27001."""
    mappings = mappings_data if mappings_data is not None else load_mappings()
    active_catalog = catalog if catalog is not None else load_catalog()

    scoring_cfg = mappings.get("scoring", {})
    sev_weights: dict[str, int] = {
        str(k): int(v)
        for k, v in scoring_cfg.get(
            "severity_weights",
            {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0},
        ).items()
    }
    max_depth = int(scoring_cfg.get("inheritance_max_depth", 3))
    cwe_mappings: dict[str, Any] = mappings.get("cwe_mappings", {})
    wstg_mappings: dict[str, Any] = mappings.get("wstg_mappings", {})
    check_overrides: dict[str, Any] = mappings.get("check_overrides", {})
    frameworks_meta: dict[str, Any] = mappings.get("frameworks", {})

    if framework == "all":
        selected_fws: tuple[InternalFrameworkKey, ...] = _ORDERED_FRAMEWORKS
    else:
        if framework not in _CLI_TO_INTERNAL_FW:
            raise ValueError(f"Unsupported compliance framework: {framework}")
        selected_fws = (_CLI_TO_INTERNAL_FW[framework],)

    fw_results: list[FrameworkReadiness] = []
    total_earned_all = 0
    total_tested_all = 0

    for fw_key in selected_fws:
        fw_info = frameworks_meta.get(fw_key, {})
        defined_controls: dict[str, Any] = fw_info.get("controls", {})

        fails_by_ctrl: dict[str, list[Finding]] = {}
        passes_by_ctrl: dict[str, list[Finding]] = {}

        for finding in artifact.findings:
            if finding.status not in ("fail", "pass"):
                continue
            mapped_ctrls = set(
                _resolve_cwe_controls(
                    finding.cwe_id, fw_key, cwe_mappings, active_catalog, max_depth
                )
            )
            wstg_ctrls = [str(c) for c in wstg_mappings.get(finding.wstg_id, {}).get(fw_key, [])]
            if not mapped_ctrls:
                mapped_ctrls.update(wstg_ctrls)
            elif len(wstg_ctrls) == 1:
                mapped_ctrls.update(wstg_ctrls)
            if finding.check_id and finding.check_id in check_overrides:
                extra = check_overrides[finding.check_id].get(fw_key, [])
                mapped_ctrls.update(str(c) for c in extra)

            for ctrl_id in mapped_ctrls:
                if ctrl_id not in defined_controls:
                    continue
                if finding.status == "fail":
                    fails_by_ctrl.setdefault(ctrl_id, []).append(finding)
                elif finding.status == "pass":
                    passes_by_ctrl.setdefault(ctrl_id, []).append(finding)

        evaluated_controls: list[ControlEvaluation] = []
        earned_weight = 0
        tested_weight = 0
        passed_count = 0
        failed_count = 0
        untested_count = 0

        for ctrl_id, raw_meta in defined_controls.items():
            desc, min_level, chapter = _extract_control_meta(raw_meta)
            ctrl_fails = fails_by_ctrl.get(ctrl_id, [])
            ctrl_passes = passes_by_ctrl.get(ctrl_id, [])

            if ctrl_fails:
                weight = max((sev_weights.get(f.severity, 1) for f in ctrl_fails), default=1)
                weight = max(weight, 1)
                tested_weight += weight
                failed_count += 1
                evaluated_controls.append(
                    ControlEvaluation(
                        control_id=ctrl_id,
                        description=desc,
                        status="fail",
                        weight=weight,
                        min_level=min_level,
                        chapter=chapter,
                        failing_findings=tuple(ctrl_fails),
                    )
                )
            elif ctrl_passes:
                weight = max((sev_weights.get(f.severity, 1) for f in ctrl_passes), default=1)
                weight = max(weight, 1)
                earned_weight += weight
                tested_weight += weight
                passed_count += 1
                evaluated_controls.append(
                    ControlEvaluation(
                        control_id=ctrl_id,
                        description=desc,
                        status="pass",
                        weight=weight,
                        min_level=min_level,
                        chapter=chapter,
                        passing_check_ids=tuple(
                            dict.fromkeys(f.check_id or f.wstg_id for f in ctrl_passes)
                        ),
                    )
                )
            else:
                untested_count += 1
                evaluated_controls.append(
                    ControlEvaluation(
                        control_id=ctrl_id,
                        description=desc,
                        status="untested",
                        weight=0,
                        min_level=min_level,
                        chapter=chapter,
                    )
                )

        score = round((earned_weight / tested_weight) * 100.0, 1) if tested_weight > 0 else None
        total_earned_all += earned_weight
        total_tested_all += tested_weight

        fw_results.append(
            FrameworkReadiness(
                framework_key=_INTERNAL_TO_CLI_FW[fw_key],
                name=str(fw_info.get("name", fw_key)),
                version=str(fw_info.get("version", "")),
                readiness_score=score,
                earned_weight=earned_weight,
                tested_weight=tested_weight,
                passed_controls=passed_count,
                failed_controls=failed_count,
                untested_controls=untested_count,
                total_controls=len(defined_controls),
                controls=tuple(evaluated_controls),
            )
        )

    overall_score = (
        round((total_earned_all / total_tested_all) * 100.0, 1) if total_tested_all > 0 else None
    )
    meta = artifact.scan_metadata
    return ComplianceReport(
        scan_id=meta.scan_id,
        target=meta.target,
        scan_mode=meta.scan_mode,
        timestamp_utc=meta.timestamp_utc,
        framework_filter=framework,
        overall_readiness_score=overall_score,
        frameworks=tuple(fw_results),
    )
