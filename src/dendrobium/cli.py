"""CLI entrypoint and flag handling for Dendrobium."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass, replace
import getpass
from pathlib import Path
import re
import sys
from typing import Literal
from urllib.parse import urlparse

from dendrobium import __version__
from dendrobium.compliance.evaluator import evaluate_compliance
from dendrobium.config.credentials import (
    CredentialStoreError,
    clear_zap_credentials,
    save_zap_credentials,
)
from dendrobium.config.settings import NmapMode, SettingsError, load_settings
from dendrobium.reporting.console import (
    print_banner,
    print_compliance_report,
    print_error,
    print_history,
    print_info,
    print_scan_progress,
    print_scan_summary,
    print_verbose,
)
from dendrobium.reporting.exporter import export_artifact
from dendrobium.scanner.baseline.probe import ScanConnectionError
from dendrobium.scanner.nmap.client import NmapScannerError
from dendrobium.scanner.runner import run_baseline_scan, run_full_scan
from dendrobium.scanner.zap.client import ZapAuthError, ZapConfig, ZapScannerError
from dendrobium.storage.store import ScanNotFoundError, ScanStore

FrameworkChoice = Literal["all", "asvs", "pci-dss", "iso27001"]
CommandMode = Literal[
    "baseline",
    "full",
    "compliance",
    "history",
    "save-zap-key",
    "clear-zap-key",
]

SUPPORTED_FRAMEWORKS: tuple[FrameworkChoice, ...] = (
    "all",
    "asvs",
    "pci-dss",
    "iso27001",
)
SUPPORTED_OUTPUT_EXTENSIONS: frozenset[str] = frozenset({".json", ".md", ".markdown"})
_NMAP_SCRIPT_NAME_RE = re.compile(r"^[+]?[A-Za-z0-9._-]+$")


class CLIValidationError(Exception):
    """Raised when CLI flag combinations or arguments are invalid."""


@dataclass(frozen=True)
class CLIConfig:
    """Validated CLI execution configuration."""

    mode: CommandMode
    target_url: str | None = None
    scan_reference: str | None = None
    use_latest: bool = False
    run_compliance: bool = False
    framework: FrameworkChoice = "all"
    verbose: bool = False
    output_path: Path | None = None
    config_path: Path | None = None
    zap_url: str | None = None
    zap_api_key: str | None = None
    save_zap_key: bool = False
    zap_auto_start: bool | None = None
    zap_bin: str | None = None
    nmap_mode: NmapMode | None = None
    nmap_bin: str | None = None
    nmap_timeout: float | None = None
    nmap_scripts: tuple[str, ...] | None = None
    nmap_check_http_port: bool | None = None


class _DendrobiumArgumentParser(argparse.ArgumentParser):
    """Custom ArgumentParser raising CLIValidationError instead of calling sys.exit on error."""

    def error(self, message: str) -> None:
        raise CLIValidationError(message)


def build_parser() -> argparse.ArgumentParser:
    """Construct the Dendrobium CLI argument parser."""
    parser = _DendrobiumArgumentParser(
        prog="dendrobium",
        description=(
            "Automated web security and compliance scanner using OWASP WSTG, "
            "OWASP ZAP, and MITRE CWE."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  dendrobium -b https://example.com\n"
            "  dendrobium -bc https://example.com\n"
            "  dendrobium -fcv https://example.com --framework pci-dss\n"
            "  dendrobium -f https://example.com --config dendrobium.json\n"
            "  dendrobium --history\n"
            "  dendrobium --save-zap-key\n"
            "  dendrobium -c 20261204-005800-a1b2c3\n"
            "  dendrobium -c --latest"
        ),
    )

    parser.add_argument(
        "target",
        nargs="?",
        metavar="TARGET",
        help="Target URL for -b/-f scans, or saved scan_id/file path for standalone -c.",
    )
    parser.add_argument(
        "-b",
        "--baseline",
        action="store_true",
        help="Run passive baseline WSTG scan and save scan artifact.",
    )
    parser.add_argument(
        "-f",
        "--full",
        action="store_true",
        help="Run full active scan (OWASP ZAP + baseline) and save scan artifact.",
    )
    parser.add_argument(
        "-c",
        "--compliance",
        action="store_true",
        help="Calculate compliance readiness score (with -b/-f or on a saved scan).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print detailed evidence, headers, and remediation steps.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Export report to a file (.json or .md).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="store_true",
        help="Show Dendrobium version and exit.",
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Path to settings JSON file (auto-loads ./dendrobium.json when present).",
    )
    parser.add_argument(
        "--framework",
        choices=SUPPORTED_FRAMEWORKS,
        default=None,
        help="Scope compliance scoring (all, asvs, pci-dss, iso27001). Default: all.",
    )
    parser.add_argument(
        "--latest",
        action="store_true",
        help="Target the most recent saved scan when running standalone -c.",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="List previously saved scans (scan_id, timestamp, target, mode).",
    )
    parser.add_argument(
        "--zap-url",
        default=None,
        metavar="URL",
        help="Override OWASP ZAP daemon URL for -f mode.",
    )
    parser.add_argument(
        "--zap-api-key",
        default=None,
        metavar="KEY",
        help="Override OWASP ZAP API key for -f mode.",
    )
    parser.add_argument(
        "--save-zap-key",
        action="store_true",
        help="Securely save the OWASP ZAP API key for future -f scans (prompts if --zap-api-key is omitted).",
    )
    parser.add_argument(
        "--clear-zap-key",
        action="store_true",
        help="Remove the saved OWASP ZAP API key from local secure storage.",
    )
    parser.add_argument(
        "--zap-bin",
        default=None,
        metavar="PATH",
        help="Override path to the OWASP ZAP launcher (zap.bat / zap.sh) for -f mode.",
    )
    parser.add_argument(
        "--no-zap-autostart",
        action="store_true",
        help="Disable automatic headless OWASP ZAP launch when no ZAP daemon is reachable.",
    )
    parser.add_argument(
        "--nmap",
        action="store_true",
        help="Require Nmap for deep TLS, HTTP methods, and exposed port checks during -b/-f.",
    )
    parser.add_argument(
        "--no-nmap",
        action="store_true",
        help="Disable Nmap and run native Python passive checks only.",
    )
    parser.add_argument(
        "--nmap-bin",
        default=None,
        metavar="PATH",
        help="Override path to the Nmap executable.",
    )
    parser.add_argument(
        "--nmap-timeout",
        default=None,
        metavar="SECONDS",
        help="Override Nmap scan timeout in seconds.",
    )
    parser.add_argument(
        "--nmap-scripts",
        default=None,
        metavar="SCRIPTS",
        help="Comma-separated Nmap NSE scripts to run (e.g. ssl-enum-ciphers,ssl-cert,http-methods).",
    )
    parser.add_argument(
        "--no-nmap-port-check",
        action="store_true",
        help="Skip probing TCP port 80 when scanning HTTPS port 443.",
    )

    return parser


def _is_valid_http_url(value: str) -> bool:
    """Return True if value is an http:// or https:// URL with a network host."""
    parsed = urlparse(value)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _parse_nmap_timeout_arg(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise CLIValidationError(
            f"Invalid --nmap-timeout '{raw}': must be a positive number."
        ) from exc
    if value <= 0:
        raise CLIValidationError(f"Invalid --nmap-timeout '{raw}': must be greater than 0.")
    return value


def _parse_nmap_scripts_arg(raw: str) -> tuple[str, ...]:
    tokens = [part.strip() for part in raw.split(",") if part.strip()]
    if not tokens:
        raise CLIValidationError(
            "Invalid --nmap-scripts: provide at least one comma-separated script name."
        )
    scripts: list[str] = []
    for tok in tokens:
        if not _NMAP_SCRIPT_NAME_RE.match(tok):
            raise CLIValidationError(f"Invalid Nmap script name '{tok}' in --nmap-scripts.")
        if tok not in scripts:
            scripts.append(tok)
    return tuple(scripts)


def validate_args(ns: argparse.Namespace) -> CLIConfig:
    """Validate parsed CLI namespace and return a strongly typed CLIConfig."""
    config_path = Path(ns.config) if ns.config is not None else None
    has_nmap_opts = any(
        (
            ns.nmap_bin is not None,
            ns.nmap_timeout is not None,
            ns.nmap_scripts is not None,
            ns.no_nmap_port_check,
        )
    )

    if ns.nmap and ns.no_nmap:
        raise CLIValidationError("Cannot combine --nmap and --no-nmap.")

    if ns.no_nmap and has_nmap_opts:
        raise CLIValidationError(
            "Cannot combine --no-nmap with --nmap-bin, --nmap-timeout, "
            "--nmap-scripts, or --no-nmap-port-check."
        )

    if (ns.nmap or ns.no_nmap or has_nmap_opts) and not (ns.baseline or ns.full):
        raise CLIValidationError(
            "Nmap flags (--nmap, --no-nmap, --nmap-bin, --nmap-timeout, "
            "--nmap-scripts, --no-nmap-port-check) can only be used with "
            "--baseline (-b) or --full (-f)."
        )

    if ns.save_zap_key and ns.clear_zap_key:
        raise CLIValidationError("Cannot combine --save-zap-key and --clear-zap-key.")

    if ns.clear_zap_key:
        if any(
            (
                ns.baseline,
                ns.full,
                ns.compliance,
                ns.history,
                ns.latest,
                ns.framework is not None,
                ns.output is not None,
                ns.target is not None,
                ns.zap_url is not None,
                ns.zap_api_key is not None,
                ns.zap_bin is not None,
                ns.no_zap_autostart,
                ns.nmap,
                ns.no_nmap,
                has_nmap_opts,
            )
        ):
            raise CLIValidationError(
                "--clear-zap-key cannot be combined with scan, compliance, or other ZAP flags."
            )
        return CLIConfig(mode="clear-zap-key", verbose=ns.verbose, config_path=config_path)

    if ns.history:
        if any(
            (
                ns.baseline,
                ns.full,
                ns.compliance,
                ns.latest,
                ns.framework is not None,
                ns.output is not None,
                ns.target is not None,
                ns.zap_url is not None,
                ns.zap_api_key is not None,
                ns.save_zap_key,
                ns.clear_zap_key,
                ns.zap_bin is not None,
                ns.no_zap_autostart,
                ns.nmap,
                ns.no_nmap,
                has_nmap_opts,
            )
        ):
            raise CLIValidationError(
                "--history cannot be combined with scan, compliance, or output flags."
            )
        return CLIConfig(mode="history", verbose=ns.verbose, config_path=config_path)

    if ns.baseline and ns.full:
        raise CLIValidationError(
            "Cannot combine --baseline (-b) and --full (-f); choose one scan mode."
        )

    if (ns.zap_bin is not None or ns.no_zap_autostart) and not ns.full:
        raise CLIValidationError(
            "--zap-bin and --no-zap-autostart can only be used with --full (-f)."
        )

    if (ns.zap_url is not None or ns.zap_api_key is not None) and not (ns.full or ns.save_zap_key):
        raise CLIValidationError(
            "--zap-url and --zap-api-key can only be used with --full (-f) or --save-zap-key."
        )

    if ns.zap_url is not None and not _is_valid_http_url(ns.zap_url):
        raise CLIValidationError(
            f"Invalid --zap-url '{ns.zap_url}': must start with http:// or https://."
        )

    if ns.save_zap_key and not ns.full:
        if any(
            (
                ns.baseline,
                ns.compliance,
                ns.latest,
                ns.framework is not None,
                ns.output is not None,
                ns.target is not None,
            )
        ):
            raise CLIValidationError(
                "--save-zap-key can only run standalone, with --zap-url/--zap-api-key, or with --full (-f)."
            )
        return CLIConfig(
            mode="save-zap-key",
            verbose=ns.verbose,
            config_path=config_path,
            zap_url=ns.zap_url,
            zap_api_key=ns.zap_api_key,
            save_zap_key=True,
        )

    if ns.framework is not None and not ns.compliance:
        raise CLIValidationError("--framework requires --compliance (-c) to be enabled.")

    output_path: Path | None = None
    if ns.output is not None:
        output_path = Path(ns.output)
        if output_path.suffix.lower() not in SUPPORTED_OUTPUT_EXTENSIONS:
            raise CLIValidationError(
                "Output file (-o) must use a .json, .md, or .markdown extension."
            )

    framework: FrameworkChoice = ns.framework if ns.framework is not None else "all"

    # Mode 1 & 2: New scan (-b or -f), optionally paired with -c
    if ns.baseline or ns.full:
        if ns.latest:
            raise CLIValidationError(
                "--latest can only be used with standalone --compliance (-c), not with -b or -f."
            )
        if not ns.target:
            flag_label = "--baseline (-b)" if ns.baseline else "--full (-f)"
            raise CLIValidationError(
                f"{flag_label} requires a target URL (e.g., https://example.com)."
            )
        if not _is_valid_http_url(ns.target):
            raise CLIValidationError(
                f"Invalid target URL '{ns.target}': must start with http:// or https://."
            )
        scan_mode: CommandMode = "baseline" if ns.baseline else "full"
        nmap_mode: NmapMode | None = "always" if ns.nmap else ("never" if ns.no_nmap else None)
        nmap_timeout = (
            _parse_nmap_timeout_arg(ns.nmap_timeout) if ns.nmap_timeout is not None else None
        )
        nmap_scripts = (
            _parse_nmap_scripts_arg(ns.nmap_scripts) if ns.nmap_scripts is not None else None
        )
        nmap_check_http_port = False if ns.no_nmap_port_check else None
        zap_auto_start = False if ns.no_zap_autostart else None
        return CLIConfig(
            mode=scan_mode,
            target_url=ns.target,
            run_compliance=ns.compliance,
            framework=framework,
            verbose=ns.verbose,
            output_path=output_path,
            config_path=config_path,
            zap_url=ns.zap_url,
            zap_api_key=ns.zap_api_key,
            save_zap_key=ns.save_zap_key,
            zap_auto_start=zap_auto_start,
            zap_bin=ns.zap_bin,
            nmap_mode=nmap_mode,
            nmap_bin=ns.nmap_bin,
            nmap_timeout=nmap_timeout,
            nmap_scripts=nmap_scripts,
            nmap_check_http_port=nmap_check_http_port,
        )

    # Mode 3: Standalone compliance evaluation on a saved scan (-c)
    if ns.compliance:
        if ns.latest and ns.target is not None:
            raise CLIValidationError(
                "Specify either a <scan_id> or --latest with --compliance (-c), not both."
            )
        if not ns.latest and ns.target is None:
            raise CLIValidationError(
                "Standalone --compliance (-c) requires a saved <scan_id> or --latest."
            )
        return CLIConfig(
            mode="compliance",
            scan_reference=ns.target,
            use_latest=ns.latest,
            run_compliance=True,
            framework=framework,
            verbose=ns.verbose,
            output_path=output_path,
            config_path=config_path,
        )

    raise CLIValidationError(
        "No action specified. Use -b (baseline), -f (full), -c (compliance), "
        "--history, --save-zap-key, or --clear-zap-key."
    )


def _prompt_zap_api_key(prompt: str) -> str | None:
    try:
        entered = getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        return None
    cleaned = entered.strip()
    return cleaned if cleaned else None


def _finalize_scan_output(
    artifact: object,
    config: CLIConfig,
    active_store: ScanStore,
) -> int:
    from dendrobium.models.scan import ScanArtifact

    assert isinstance(artifact, ScanArtifact)
    saved_path = active_store.save(artifact)
    print_scan_summary(artifact, saved_path, verbose=config.verbose)

    compliance_report = None
    if config.run_compliance:
        compliance_report = evaluate_compliance(artifact, framework=config.framework)
        print_compliance_report(compliance_report, verbose=config.verbose)

    if config.output_path is not None:
        export_artifact(artifact, config.output_path, compliance_report=compliance_report)
        print_info(f"Exported report to {config.output_path}")
    return 0


def dispatch(config: CLIConfig, *, store: ScanStore | None = None) -> int:
    """Execute the validated CLI command configuration."""
    if config.mode == "clear-zap-key":
        try:
            cred_path, removed = clear_zap_credentials()
        except CredentialStoreError as exc:
            print_error(str(exc))
            return 1
        if removed:
            print_info(f"Removed saved OWASP ZAP credentials at {cred_path}")
        else:
            print_info(f"No saved OWASP ZAP credentials found at {cred_path}")
        return 0

    if config.mode == "save-zap-key":
        raw_key = config.zap_api_key.strip() if config.zap_api_key else ""
        if not raw_key:
            prompted = _prompt_zap_api_key("Enter OWASP ZAP API key: ")
            raw_key = prompted or ""
        if not raw_key:
            print_error(
                "No OWASP ZAP API key provided. Pass --zap-api-key or enter it at the prompt."
            )
            return 1
        try:
            cred_path, protection = save_zap_credentials(raw_key, base_url=config.zap_url)
        except CredentialStoreError as exc:
            print_error(str(exc))
            return 1
        print_info(f"Saved OWASP ZAP API key securely ({protection}) at {cred_path}")
        return 0

    try:
        settings = load_settings(
            config.config_path,
            zap_url=config.zap_url,
            zap_api_key=config.zap_api_key,
            zap_auto_start=config.zap_auto_start,
            zap_binary_path=config.zap_bin,
            nmap_mode=config.nmap_mode,
            nmap_binary_path=config.nmap_bin,
            nmap_timeout=config.nmap_timeout,
            nmap_scripts=config.nmap_scripts,
            nmap_check_exposed_http_port=config.nmap_check_http_port,
        )
    except SettingsError as exc:
        print_error(str(exc))
        return 2

    active_store = store if store is not None else ScanStore(settings.storage.scans_dir)

    if config.mode == "history":
        print_verbose(f"Storage lookup path: {active_store.scans_dir}", config.verbose)
        summaries = active_store.list_scans()
        print_history(summaries, verbose=config.verbose)
        return 0

    if config.mode == "baseline":
        assert config.target_url is not None
        print_info(f"Starting Baseline passive WSTG scan against {config.target_url}")
        print_verbose(
            f"Verbose output enabled; scan mode=baseline, nmap={settings.nmap.mode}",
            config.verbose,
        )
        try:
            artifact = run_baseline_scan(
                config.target_url,
                settings=settings,
                on_progress=lambda msg: print_scan_progress(msg, verbose=config.verbose),
            )
        except (ScanConnectionError, NmapScannerError) as exc:
            print_error(str(exc))
            return 1
        return _finalize_scan_output(artifact, config, active_store)

    if config.mode == "full":
        assert config.target_url is not None
        zap_cfg = ZapConfig.from_settings(settings.zap)
        if config.save_zap_key:
            key_to_save = (config.zap_api_key or zap_cfg.api_key).strip()
            if not key_to_save:
                key_to_save = _prompt_zap_api_key("Enter OWASP ZAP API key: ") or ""
            if not key_to_save:
                print_error(
                    "No OWASP ZAP API key provided. Pass --zap-api-key or enter it at the prompt."
                )
                return 1
            try:
                cred_path, protection = save_zap_credentials(key_to_save, base_url=config.zap_url)
            except CredentialStoreError as exc:
                print_error(str(exc))
                return 1
            print_info(f"Saved OWASP ZAP API key securely ({protection}) at {cred_path}")
            zap_cfg = replace(zap_cfg, api_key=key_to_save)

        print_info(f"Starting Full active scan (OWASP ZAP + baseline) against {config.target_url}")
        print_verbose(
            f"Verbose output enabled; ZAP daemon={zap_cfg.base_url}",
            config.verbose,
        )
        try:
            artifact = run_full_scan(
                config.target_url,
                settings=settings,
                zap_config=zap_cfg,
                on_progress=lambda msg: print_scan_progress(msg, verbose=config.verbose),
            )
        except ZapAuthError as exc:
            print_error(str(exc))
            if sys.stdin.isatty() and not config.zap_api_key:
                entered = _prompt_zap_api_key(
                    "Enter OWASP ZAP API key to save securely and retry (leave blank to cancel): "
                )
                if not entered:
                    return 1
                try:
                    cred_path, protection = save_zap_credentials(entered, base_url=config.zap_url)
                except CredentialStoreError as cred_exc:
                    print_error(str(cred_exc))
                    return 1
                print_info(f"Saved OWASP ZAP API key securely ({protection}) at {cred_path}")
                zap_cfg = replace(zap_cfg, api_key=entered)
                try:
                    artifact = run_full_scan(
                        config.target_url,
                        settings=settings,
                        zap_config=zap_cfg,
                        on_progress=lambda msg: print_scan_progress(msg, verbose=config.verbose),
                    )
                except (ScanConnectionError, ZapScannerError, NmapScannerError) as retry_exc:
                    print_error(str(retry_exc))
                    return 1
            else:
                return 1
        except (ScanConnectionError, ZapScannerError, NmapScannerError) as exc:
            print_error(str(exc))
            return 1
        return _finalize_scan_output(artifact, config, active_store)

    if config.mode == "compliance":
        source_desc = (
            "most recent saved scan (--latest)"
            if config.use_latest
            else f"saved scan '{config.scan_reference}'"
        )
        print_info(
            f"Evaluating compliance readiness on {source_desc} (framework: {config.framework})"
        )
        try:
            artifact = active_store.load(config.scan_reference, latest=config.use_latest)
        except ScanNotFoundError as exc:
            print_error(str(exc))
            return 1
        print_verbose(
            f"Loaded scan '{artifact.scan_metadata.scan_id}' ({artifact.scan_metadata.target})",
            config.verbose,
        )
        compliance_report = evaluate_compliance(artifact, framework=config.framework)
        print_compliance_report(compliance_report, verbose=config.verbose)
        if config.output_path is not None:
            export_artifact(artifact, config.output_path, compliance_report=compliance_report)
            print_info(f"Exported report to {config.output_path}")
        return 0

    return 0


def main(argv: Sequence[str] | None = None, *, store: ScanStore | None = None) -> int:
    """Entrypoint for the dendrobium CLI."""
    args_list = list(sys.argv[1:] if argv is None else argv)

    print_banner()

    parser = build_parser()
    if not args_list:
        parser.print_help()
        return 0

    try:
        parsed = parser.parse_args(args_list)
        if parsed.version:
            print(f"dendrobium {__version__}")
            return 0
        config = validate_args(parsed)
    except CLIValidationError as exc:
        print_error(str(exc))
        print_info("Run 'dendrobium --help' for usage examples.")
        return 2

    return dispatch(config, store=store)


if __name__ == "__main__":
    raise SystemExit(main())
