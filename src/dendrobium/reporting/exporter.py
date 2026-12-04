"""JSON and Markdown report file exporters (-o)."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

from dendrobium.models.scan import ScanArtifact

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def render_markdown_report(artifact: ScanArtifact) -> str:
    """Format a ScanArtifact as a standalone Markdown report."""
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
        "## Failed Findings",
        "",
    ]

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


def export_artifact(artifact: ScanArtifact, output_path: Path) -> Path:
    """Write a ScanArtifact to output_path as JSON (.json) or Markdown (.md/.markdown)."""
    ext = output_path.suffix.lower()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if ext == ".json":
        content = json.dumps(artifact.to_dict(), indent=2, ensure_ascii=False) + "\n"
    elif ext in {".md", ".markdown"}:
        content = render_markdown_report(artifact)
    else:
        raise ValueError(f"Unsupported export file extension: {ext}")
    output_path.write_text(content, encoding="utf-8", newline="\n")
    return output_path
