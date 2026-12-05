"""JSON and Markdown report file exporters (-o)."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

from dendrobium.compliance.evaluator import ComplianceReport
from dendrobium.models.scan import ScanArtifact

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def render_markdown_report(
    artifact: ScanArtifact,
    *,
    compliance_report: ComplianceReport | None = None,
) -> str:
    """Format a ScanArtifact (and optional ComplianceReport) as Markdown."""
    meta = artifact.scan_metadata
    failed = sorted(
        (f for f in artifact.findings if f.status == "fail"),
        key=lambda f: (_SEVERITY_RANK.get(f.severity, 99), f.wstg_id),
    )
    passed = [f for f in artifact.findings if f.status == "pass"]
    not_applicable = [f for f in artifact.findings if f.status == "not_applicable"]
    sev_counts = Counter(f.severity for f in failed)

    lines: list[str] = [
        f"# Dendrobium Scan Report - `{meta.scan_id}`",
        "",
        "## Scan Metadata",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Scan ID | `{meta.scan_id}` |",
        f"| Target | `{meta.target}` |",
        f"| Mode | `{meta.scan_mode}` |",
        f"| Timestamp (UTC) | `{meta.timestamp_utc}` |",
        f"| WSTG Scope | {', '.join(f'`{w}`' for w in meta.checks_executed)} |",
        "",
        "## Summary",
        "",
        f"- **Failed:** {len(failed)} "
        f"(Critical: {sev_counts['critical']}, High: {sev_counts['high']}, "
        f"Medium: {sev_counts['medium']}, Low: {sev_counts['low']})",
        f"- **Passed:** {len(passed)}",
        f"- **Not Applicable:** {len(not_applicable)}",
        "",
    ]

    if compliance_report is not None:
        overall_str = (
            f"{compliance_report.overall_readiness_score:.1f}%"
            if compliance_report.overall_readiness_score is not None
            else "N/A"
        )
        lines.extend(
            [
                "## Compliance Readiness",
                "",
                f"- **Overall Readiness Score:** `{overall_str}`",
                "",
                "| Framework | Readiness Score | Passed | Failed | Untested |",
                "| :--- | :--- | ---: | ---: | ---: |",
            ]
        )
        for fw in compliance_report.frameworks:
            fw_score = f"{fw.readiness_score:.1f}%" if fw.readiness_score is not None else "N/A"
            lines.append(
                f"| {fw.name} {fw.version} | `{fw_score}` | {fw.passed_controls} | "
                f"{fw.failed_controls} | {fw.untested_controls} |"
            )
        lines.append("")

        for fw in compliance_report.frameworks:
            if not fw.failed_gaps:
                continue
            lines.extend(
                [
                    f"### {fw.name} {fw.version} Gaps",
                    "",
                    "| Control | CWEs | Description |",
                    "| :--- | :--- | :--- |",
                ]
            )
            for gap in sorted(fw.failed_gaps, key=lambda g: (-g.weight, g.control_id)):
                cwes = ", ".join(f"`{c}`" for c in sorted({f.cwe_id for f in gap.failing_findings}))
                safe_desc = gap.description.replace("|", "\\|")
                lines.append(f"| `{gap.control_id}` | {cwes} | {safe_desc} |")
            lines.append("")

    lines.extend(["## Failed Findings", ""])

    if not failed:
        lines.append("No failing controls detected.")
        lines.append("")
    else:
        for item in failed:
            check_ref = f"`{item.check_id}` | " if item.check_id else ""
            lines.extend(
                [
                    f"### [{item.severity.upper()}] {item.title}",
                    "",
                    f"- **Identifiers:** {check_ref}`{item.wstg_id}` | `{item.cwe_id}`",
                    f"- **Source:** `{item.source}`",
                    f"- **Evidence:** {item.evidence}",
                    f"- **Remediation:** {item.remediation}",
                    "",
                ]
            )

    if passed or not_applicable:
        lines.extend(
            [
                "## Passed & Not-Applicable Controls",
                "",
                "| Status | Check | WSTG | CWE | Details |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in [*passed, *not_applicable]:
            safe_ev = item.evidence.replace("|", "\\|")
            label = item.check_id or item.title
            lines.append(
                f"| `{item.status}` | `{label}` | `{item.wstg_id}` | `{item.cwe_id}` | {safe_ev} |"
            )
        lines.append("")

    return "\n".join(lines)


def export_artifact(
    artifact: ScanArtifact,
    output_path: Path,
    *,
    compliance_report: ComplianceReport | None = None,
) -> Path:
    """Write a ScanArtifact (and optional ComplianceReport) as JSON or Markdown."""
    ext = output_path.suffix.lower()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if ext == ".json":
        payload = artifact.to_dict()
        if compliance_report is not None:
            payload["compliance"] = compliance_report.to_dict()
        content = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif ext in {".md", ".markdown"}:
        content = render_markdown_report(artifact, compliance_report=compliance_report)
    else:
        raise ValueError(f"Unsupported export file extension: {ext}")
    output_path.write_text(content, encoding="utf-8", newline="\n")
    return output_path
