"""Scan orchestrator for baseline and full scan modes."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
import secrets
from typing import Any

from dendrobium.config.settings import DendrobiumSettings, load_settings
from dendrobium.models.catalog import TechnicalCWECatalog, load_catalog
from dendrobium.models.scan import Finding, ScanArtifact, ScanMetadata
from dendrobium.scanner.baseline.cookies import evaluate_cookie_checks
from dendrobium.scanner.baseline.headers import evaluate_header_checks
from dendrobium.scanner.baseline.probe import (
    PassiveTargetSnapshot,
    collect_passive_snapshot,
)
from dendrobium.scanner.baseline.tls import evaluate_tls_checks
from dendrobium.scanner.nmap.client import NmapClient, NmapScanResult
from dendrobium.scanner.nmap.normalizer import apply_nmap_results
from dendrobium.scanner.zap.client import ProgressCallback, ZapClient, ZapConfig
from dendrobium.scanner.zap.normalizer import normalize_zap_alerts


def generate_scan_id(now: datetime | None = None) -> str:
    """Generate a timestamped scan identifier (YYYYMMDD-HHMMSS-<6hex>)."""
    ts = now if now is not None else datetime.now(timezone.utc)
    return f"{ts.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"


def _emit(on_progress: ProgressCallback | None, message: str) -> None:
    if on_progress is not None:
        on_progress(message)


def _execute_baseline_phase(
    target_url: str,
    cfg: DendrobiumSettings,
    active_catalog: TechnicalCWECatalog,
    *,
    timeout: float | None = None,
    snapshot: PassiveTargetSnapshot | None = None,
    nmap_result: NmapScanResult | None = None,
    on_progress: ProgressCallback | None = None,
) -> tuple[PassiveTargetSnapshot, list[Finding]]:
    """Run passive HTTP/TLS collection and all 15 baseline checks with progress updates."""
    _emit(on_progress, "Baseline Scan progress: 0%")
    target_snapshot = (
        snapshot
        if snapshot is not None
        else collect_passive_snapshot(
            target_url,
            baseline_settings=cfg.baseline,
            timeout=timeout,
        )
    )
    _emit(on_progress, "Baseline Scan progress: 25%")

    header_findings = evaluate_header_checks(
        target_snapshot,
        active_catalog,
        min_hsts_max_age=cfg.baseline.min_hsts_max_age,
    )
    _emit(on_progress, "Baseline Scan progress: 60%")

    tls_findings = evaluate_tls_checks(target_snapshot, active_catalog)
    _emit(on_progress, "Baseline Scan progress: 85%")

    cookie_findings = evaluate_cookie_checks(target_snapshot, active_catalog)
    _emit(on_progress, "Baseline Scan progress: 100%")

    findings = [*header_findings, *tls_findings, *cookie_findings]
    failed = sum(1 for f in findings if f.status == "fail")
    passed = sum(1 for f in findings if f.status == "pass")
    na = sum(1 for f in findings if f.status == "not_applicable")
    _emit(
        on_progress,
        f"Baseline Scan complete (HTTP {target_snapshot.status_code} -> "
        f"{target_snapshot.final_url}): {failed} failed, {passed} passed, {na} n/a",
    )

    effective_nmap = nmap_result
    if effective_nmap is None and snapshot is None and cfg.nmap.mode != "never":
        effective_nmap = NmapClient(cfg.nmap).scan_target(
            target_snapshot.final_url,
            on_progress=on_progress,
        )
    if effective_nmap is not None:
        findings = apply_nmap_results(findings, target_snapshot, effective_nmap, active_catalog)

    return target_snapshot, findings


def run_baseline_scan(
    target_url: str,
    *,
    settings: DendrobiumSettings | None = None,
    timeout: float | None = None,
    on_progress: ProgressCallback | None = None,
    snapshot: PassiveTargetSnapshot | None = None,
    nmap_result: NmapScanResult | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ScanArtifact:
    """Execute passive OWASP WSTG baseline checks and return a normalized ScanArtifact."""
    cfg = settings if settings is not None else load_settings()
    active_catalog = catalog if catalog is not None else load_catalog()
    _snapshot, findings = _execute_baseline_phase(
        target_url,
        cfg,
        active_catalog,
        timeout=timeout,
        snapshot=snapshot,
        nmap_result=nmap_result,
        on_progress=on_progress,
    )

    executed_wstg: dict[str, None] = {}
    for wid in active_catalog.get_wstg_ids_for_mode("baseline"):
        executed_wstg.setdefault(wid, None)
    for finding in findings:
        executed_wstg.setdefault(finding.wstg_id, None)

    now = datetime.now(timezone.utc)
    metadata = ScanMetadata(
        scan_id=generate_scan_id(now),
        target=target_url,
        scan_mode="baseline",
        timestamp_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        checks_executed=list(executed_wstg.keys()),
    )
    return ScanArtifact(scan_metadata=metadata, findings=findings)


def run_full_scan(
    target_url: str,
    *,
    settings: DendrobiumSettings | None = None,
    timeout: float | None = None,
    zap_config: ZapConfig | None = None,
    on_progress: ProgressCallback | None = None,
    snapshot: PassiveTargetSnapshot | None = None,
    nmap_result: NmapScanResult | None = None,
    raw_zap_alerts: Iterable[dict[str, Any]] | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ScanArtifact:
    """Execute passive baseline checks + OWASP ZAP active scan and normalize findings."""
    cfg = settings if settings is not None else load_settings()
    active_catalog = catalog if catalog is not None else load_catalog()
    _snapshot, baseline_findings = _execute_baseline_phase(
        target_url,
        cfg,
        active_catalog,
        timeout=timeout,
        snapshot=snapshot,
        nmap_result=nmap_result,
        on_progress=on_progress,
    )

    executed_plugins: tuple[str, ...] | None = None
    if raw_zap_alerts is None:
        eff_zap = zap_config if zap_config is not None else ZapConfig.from_settings(cfg.zap)
        client = ZapClient(eff_zap)
        alerts_list = client.scan_target(target_url, on_progress=on_progress)
        if client.last_enabled_active_scanners:
            executed_plugins = client.last_enabled_active_scanners
    else:
        alerts_list = list(raw_zap_alerts)

    zap_findings = normalize_zap_alerts(
        alerts_list,
        catalog=active_catalog,
        deduplicate_native=True,
        include_clean_active_passes=True,
        executed_zap_plugins=executed_plugins,
    )

    all_findings = [*baseline_findings, *zap_findings]
    executed_wstg: dict[str, None] = {}
    for wid in active_catalog.get_wstg_ids_for_mode("baseline"):
        executed_wstg.setdefault(wid, None)
    if executed_plugins:
        enabled_set = set(executed_plugins)
        for rule in active_catalog.zap_rules:
            if rule.plugin_id in enabled_set or rule.alert_ref in enabled_set:
                for wid in rule.wstg_ids:
                    executed_wstg.setdefault(wid, None)
    for finding in all_findings:
        executed_wstg.setdefault(finding.wstg_id, None)

    now = datetime.now(timezone.utc)
    metadata = ScanMetadata(
        scan_id=generate_scan_id(now),
        target=target_url,
        scan_mode="full",
        timestamp_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        checks_executed=list(executed_wstg.keys()),
    )
    return ScanArtifact(scan_metadata=metadata, findings=all_findings)
