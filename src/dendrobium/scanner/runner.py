"""Scan orchestrator for baseline and full scan modes."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
import secrets
from typing import Any

from dendrobium.config.settings import DendrobiumSettings, load_settings
from dendrobium.models.catalog import TechnicalCWECatalog, load_catalog
from dendrobium.models.scan import ScanArtifact, ScanMetadata
from dendrobium.scanner.baseline.cookies import evaluate_cookie_checks
from dendrobium.scanner.baseline.headers import evaluate_header_checks
from dendrobium.scanner.baseline.probe import (
    PassiveTargetSnapshot,
    collect_passive_snapshot,
)
from dendrobium.scanner.baseline.tls import evaluate_tls_checks
from dendrobium.scanner.zap.client import ProgressCallback, ZapClient, ZapConfig
from dendrobium.scanner.zap.normalizer import normalize_zap_alerts


def generate_scan_id(now: datetime | None = None) -> str:
    """Generate a timestamped scan identifier (YYYYMMDD-HHMMSS-<6hex>)."""
    ts = now if now is not None else datetime.now(timezone.utc)
    return f"{ts.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"


def run_baseline_scan(
    target_url: str,
    *,
    settings: DendrobiumSettings | None = None,
    timeout: float | None = None,
    snapshot: PassiveTargetSnapshot | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ScanArtifact:
    """Execute passive OWASP WSTG baseline checks and return a normalized ScanArtifact."""
    cfg = settings if settings is not None else load_settings()
    active_catalog = catalog if catalog is not None else load_catalog()
    target_snapshot = (
        snapshot
        if snapshot is not None
        else collect_passive_snapshot(
            target_url,
            baseline_settings=cfg.baseline,
            timeout=timeout,
        )
    )

    now = datetime.now(timezone.utc)
    scan_id = generate_scan_id(now)

    findings = [
        *evaluate_header_checks(
            target_snapshot,
            active_catalog,
            min_hsts_max_age=cfg.baseline.min_hsts_max_age,
        ),
        *evaluate_tls_checks(target_snapshot, active_catalog),
        *evaluate_cookie_checks(target_snapshot, active_catalog),
    ]

    metadata = ScanMetadata(
        scan_id=scan_id,
        target=target_url,
        scan_mode="baseline",
        timestamp_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        checks_executed=active_catalog.get_wstg_ids_for_mode("baseline"),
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
    raw_zap_alerts: Iterable[dict[str, Any]] | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ScanArtifact:
    """Execute passive baseline checks + OWASP ZAP active scan and normalize findings."""
    cfg = settings if settings is not None else load_settings()
    active_catalog = catalog if catalog is not None else load_catalog()
    target_snapshot = (
        snapshot
        if snapshot is not None
        else collect_passive_snapshot(
            target_url,
            baseline_settings=cfg.baseline,
            timeout=timeout,
        )
    )

    baseline_findings = [
        *evaluate_header_checks(
            target_snapshot,
            active_catalog,
            min_hsts_max_age=cfg.baseline.min_hsts_max_age,
        ),
        *evaluate_tls_checks(target_snapshot, active_catalog),
        *evaluate_cookie_checks(target_snapshot, active_catalog),
    ]

    if raw_zap_alerts is None:
        eff_zap = zap_config if zap_config is not None else ZapConfig.from_settings(cfg.zap)
        client = ZapClient(eff_zap)
        alerts_list = client.scan_target(target_url, on_progress=on_progress)
    else:
        alerts_list = list(raw_zap_alerts)

    zap_findings = normalize_zap_alerts(
        alerts_list,
        catalog=active_catalog,
        deduplicate_native=True,
        include_clean_active_passes=True,
    )

    all_findings = [*baseline_findings, *zap_findings]
    executed_wstg: dict[str, None] = {}
    for wid in active_catalog.get_wstg_ids_for_mode("baseline"):
        executed_wstg.setdefault(wid, None)
    for finding in zap_findings:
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
