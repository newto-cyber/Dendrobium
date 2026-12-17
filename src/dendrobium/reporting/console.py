"""Standard and verbose (-v) terminal output formatters."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
import contextlib
import ctypes
import os
from pathlib import Path
import re
import sys
from typing import TextIO

from dendrobium import __version__
from dendrobium.compliance.evaluator import ComplianceReport
from dendrobium.config.environment import DependencyReport
from dendrobium.models.scan import Finding, ScanArtifact
from dendrobium.storage.store import ScanSummary

BANNER = "█▀▄ █▀▀ █▄░█ █▀▄ █▀█ █▀█ █▄▄ █ █░█ █▀▄▀█\n█▄▀ ██▄ █░▀█ █▄▀ █▀▄ █▄█ █▄█ █ █▄█ █░▀░█"

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_ANSI_RESET = "\033[0m"
_ANSI_RED = "\033[91m"
_ANSI_GREEN = "\033[92m"
_ANSI_YELLOW = "\033[93m"
_ANSI_CYAN = "\033[96m"
_ANSI_DIM = "\033[2m"

_PROGRESS_PCT_RE = re.compile(
    r"^(Baseline Scan|Nmap Scan|ZAP (?:Spider|Active Scan)) progress:\s*(\d+)%$"
)


def _ensure_utf8(stream: TextIO) -> None:
    """Configure stream for UTF-8 output when supported by the runtime."""
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        with contextlib.suppress(OSError, ValueError):
            reconfigure(encoding="utf-8", errors="replace")


def _supports_color(stream: TextIO) -> bool:
    """Return True if stream is an interactive TTY and NO_COLOR is not set."""
    if os.environ.get("NO_COLOR"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(callable(isatty) and isatty())


def _enable_windows_ansi() -> None:
    """Enable VT100 ANSI escape processing on Windows consoles."""
    if sys.platform != "win32":
        return
    with contextlib.suppress(AttributeError, OSError):
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)


def _colorize(text: str, color: str, stream: TextIO) -> str:
    if not _supports_color(stream):
        return text
    return f"{color}{text}{_ANSI_RESET}"


def _tag_color(tag: str) -> str:
    upper = tag.strip().upper()
    if upper in ("CRITICAL", "HIGH", "FAIL"):
        return _ANSI_RED
    if upper in ("MEDIUM", "N/A"):
        return _ANSI_YELLOW
    if upper == "LOW":
        return _ANSI_CYAN
    if upper == "PASS":
        return _ANSI_GREEN
    return _ANSI_DIM


def print_banner(stream: TextIO | None = None) -> None:
    """Print the Dendrobium startup banner safely across terminal encodings."""
    out = stream if stream is not None else sys.stdout
    _enable_windows_ansi()
    _ensure_utf8(out)
    print(f"\n{BANNER}\n  v{__version__}\n", file=out)


def print_info(message: str, stream: TextIO | None = None) -> None:
    """Print a standard informational status line."""
    out = stream if stream is not None else sys.stdout
    print(f"[*] {message}", file=out)


def print_verbose(message: str, enabled: bool, stream: TextIO | None = None) -> None:
    """Print additional detail only when verbose (-v) mode is active."""
    if not enabled:
        return
    out = stream if stream is not None else sys.stdout
    print(f"[v] {message}", file=out)


def print_error(message: str, stream: TextIO | None = None) -> None:
    """Print an error message to stderr."""
    err = stream if stream is not None else sys.stderr
    print(f"[!] Error: {message}", file=err)


def print_scan_progress(
    message: str,
    *,
    verbose: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Render Baseline/ZAP scan progress bars and phase completion updates."""
    out = stream if stream is not None else sys.stdout
    cleaned = message.strip()
    match = _PROGRESS_PCT_RE.match(cleaned)
    if match:
        phase, pct_str = match.group(1), match.group(2)
        pct = max(0, min(100, int(pct_str)))
        bar_width = 25
        filled = round((pct / 100) * bar_width)
        bar = ("#" * filled) + ("-" * (bar_width - filled))
        line = f"[*] {phase:<16} {pct:>3}% [{bar}]"

        isatty = getattr(out, "isatty", None)
        if callable(isatty) and isatty():
            end = "\n" if pct >= 100 else "\r"
            print(line, end=end, file=out, flush=True)
        else:
            print(line, file=out)
        return

    if cleaned.startswith(
        (
            "Baseline Scan complete",
            "Nmap Scan complete",
            "Nmap not found",
            "Nmap Scan skipped",
            "Starting headless OWASP ZAP daemon",
            "Headless OWASP ZAP daemon",
            "Stopping temporary headless OWASP ZAP daemon",
        )
    ):
        print(f"[*] {cleaned}", file=out)
        return

    if verbose:
        print(f"[v] {cleaned}", file=out)


def print_zap_progress(
    message: str,
    enabled: bool = True,
    stream: TextIO | None = None,
) -> None:
    """Render ZAP progress with a visual bar and leading percentage."""
    if not enabled:
        return
    print_scan_progress(message, verbose=True, stream=stream)


def _format_finding_line(finding: Finding, *, tag: str, stream: TextIO) -> str:
    label = finding.check_id or finding.wstg_id
    padded_tag = f"{tag:<8}"
    colored_tag = _colorize(padded_tag, _tag_color(tag), stream)
    return f"  [{colored_tag}] {label} ({finding.wstg_id} | {finding.cwe_id}) - {finding.title}"


def print_scan_summary(
    artifact: ScanArtifact,
    saved_path: Path,
    *,
    verbose: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Render a scan summary and findings list to the terminal."""
    out = stream if stream is not None else sys.stdout
    meta = artifact.scan_metadata

    failed = sorted(
        (f for f in artifact.findings if f.status == "fail"),
        key=lambda f: (_SEVERITY_RANK.get(f.severity, 99), f.wstg_id),
    )
    passed = [f for f in artifact.findings if f.status == "pass"]
    not_applicable = [f for f in artifact.findings if f.status == "not_applicable"]
    informational = [f for f in artifact.findings if f.status == "info"]
    sev_counts = Counter(f.severity for f in failed)

    print("", file=out)
    print(f"Scan Summary ({meta.scan_id})", file=out)
    print("-" * 72, file=out)
    print(f"  Target         : {meta.target}", file=out)
    print(f"  Mode           : {meta.scan_mode}", file=out)
    print(f"  Timestamp (UTC): {meta.timestamp_utc}", file=out)
    print(f"  Saved Artifact : {saved_path}", file=out)
    info_suffix = f" | {len(informational)} info" if informational else ""
    print(
        f"  Results        : {len(failed)} failed "
        f"(critical={sev_counts['critical']}, high={sev_counts['high']}, "
        f"medium={sev_counts['medium']}, low={sev_counts['low']}) | "
        f"{len(passed)} passed | {len(not_applicable)} n/a{info_suffix}",
        file=out,
    )
    print("-" * 72, file=out)

    if failed:
        print("\nFailed Controls:\n", file=out)
        for item in failed:
            print(_format_finding_line(item, tag=item.severity.upper(), stream=out), file=out)
            if verbose:
                print(f"             Evidence   : {item.evidence}", file=out)
                print(f"             Remediation: {item.remediation}", file=out)
                print("", file=out)
    else:
        print("\n  No failing controls detected.", file=out)

    if verbose and (passed or not_applicable or informational):
        print("\nPassed, Informational, & Not-Applicable Controls:\n", file=out)
        for item in passed:
            print(_format_finding_line(item, tag="PASS", stream=out), file=out)
            print(f"             Evidence   : {item.evidence}", file=out)
            print("", file=out)
        for item in informational:
            print(_format_finding_line(item, tag="INFO", stream=out), file=out)
            print(f"             Evidence   : {item.evidence}", file=out)
            print("", file=out)
        for item in not_applicable:
            print(_format_finding_line(item, tag="N/A", stream=out), file=out)
            print(f"             Reason     : {item.evidence}", file=out)
            print("", file=out)
    print("", file=out)


def print_history(
    summaries: Sequence[ScanSummary],
    *,
    verbose: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Render the saved scan history table to the terminal."""
    out = stream if stream is not None else sys.stdout
    if not summaries:
        print_info("No saved scans found in 'scans/'.", stream=out)
        return

    print("", file=out)
    header = f"{'SCAN ID':<24} {'TIMESTAMP (UTC)':<22} {'MODE':<10} {'FAIL':>4} {'PASS':>4}  TARGET"
    print(header, file=out)
    print("-" * max(len(header) + 16, 80), file=out)
    for item in summaries:
        print(
            f"{item.scan_id:<24} {item.timestamp_utc:<22} {item.scan_mode:<10} "
            f"{item.fail_count:>4} {item.pass_count:>4}  {item.target}",
            file=out,
        )
        if verbose:
            print(f"  path: {item.path}", file=out)
    print("", file=out)


def print_compliance_report(
    report: ComplianceReport,
    *,
    verbose: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Render compliance readiness scores and control gaps to the terminal."""
    out = stream if stream is not None else sys.stdout
    overall_str = (
        f"{report.overall_readiness_score:.1f}%"
        if report.overall_readiness_score is not None
        else "N/A (no tested controls)"
    )

    print("", file=out)
    print(f"Compliance Readiness Report ({report.scan_id})", file=out)
    print("-" * 72, file=out)
    print(f"  Target         : {report.target}", file=out)
    print(f"  Scan Mode      : {report.scan_mode}", file=out)
    print(f"  Overall Score  : {overall_str}", file=out)
    print("-" * 72, file=out)
    print(
        f"  {'FRAMEWORK':<28} {'SCORE':>8} {'PASS':>6} {'FAIL':>6} {'UNTESTED':>10}",
        file=out,
    )
    for fw in report.frameworks:
        fw_label = f"{fw.name} {fw.version}".strip()
        score_str = f"{fw.readiness_score:.1f}%" if fw.readiness_score is not None else "N/A"
        print(
            f"  {fw_label:<28} {score_str:>8} {fw.passed_controls:>6} "
            f"{fw.failed_controls:>6} {fw.untested_controls:>10}",
            file=out,
        )
    print("-" * 72, file=out)

    for fw in report.frameworks:
        gaps = fw.failed_gaps
        fw_label = f"{fw.name} {fw.version}".strip()
        if not gaps:
            print(f"[{fw_label}] No compliance gaps in tested scope.", file=out)
            continue
        print(f"[{fw_label}] Compliance Gaps ({len(gaps)}):", file=out)
        for gap in sorted(gaps, key=lambda g: (-g.weight, g.control_id)):
            cwes = ", ".join(sorted({f.cwe_id for f in gap.failing_findings}))
            lvl = f" (L{gap.min_level})" if gap.min_level is not None else ""
            short_desc = (
                gap.description
                if len(gap.description) <= 78 or verbose
                else gap.description[:75] + "..."
            )
            print(f"  - {gap.control_id}{lvl} [{cwes}]: {short_desc}", file=out)
            if verbose:
                for f in gap.failing_findings:
                    print(
                        f"      Trigger    : {f.check_id or f.wstg_id} ({f.severity}) - {f.evidence}",
                        file=out,
                    )
                    print(f"      Remediation: {f.remediation}", file=out)
    print("", file=out)


def print_environment_check(
    report: DependencyReport,
    *,
    verbose: bool = False,
    stream: TextIO | None = None,
) -> None:
    """Print detected host OS profile and Nmap / OWASP ZAP availability."""
    out = stream if stream is not None else sys.stdout
    header = (
        "First-Start Environment Check" if report.is_first_start else "Environment & Tool Check"
    )
    prof = report.profile
    distro_suffix = ""
    if prof.os_family == "linux" and prof.linux_distro_id:
        ver_part = f" {prof.linux_version_id}" if prof.linux_version_id else ""
        distro_suffix = f", distro={prof.linux_distro_id}{ver_part}"

    print("", file=out)
    print(header, file=out)
    print("-" * 72, file=out)
    print(
        f"  OS             : {prof.os_name} (pkg: {prof.package_manager}{distro_suffix})",
        file=out,
    )
    if verbose or report.is_first_start:
        print(f"  Profile Saved  : {report.profile_path}", file=out)
    for tool in (report.nmap, report.zap):
        if tool.installed:
            tag = _colorize("OK     ", _ANSI_GREEN, out)
            print(f"  [{tag}] {tool.name:<10} : {tool.binary_path}", file=out)
        else:
            tag = _colorize("MISSING", _ANSI_YELLOW, out)
            print(f"  [{tag}] {tool.name:<10} : not found", file=out)
            print(f"            Install    : {tool.install_command}", file=out)
    print("-" * 72, file=out)
    print("", file=out)
