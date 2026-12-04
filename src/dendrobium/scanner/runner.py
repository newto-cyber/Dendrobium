"""Scan orchestrator for baseline and full scan modes."""

from __future__ import annotations

from datetime import datetime, timezone
import secrets

from dendrobium.models.catalog import TechnicalCWECatalog, load_catalog
from dendrobium.models.scan import ScanArtifact, ScanMetadata
from dendrobium.scanner.baseline.cookies import evaluate_cookie_checks
from dendrobium.scanner.baseline.headers import evaluate_header_checks
from dendrobium.scanner.baseline.probe import (
    DEFAULT_TIMEOUT_SECONDS,
    PassiveTargetSnapshot,
    collect_passive_snapshot,
)
from dendrobium.scanner.baseline.tls import evaluate_tls_checks


def generate_scan_id(now: datetime | None = None) -> str:
    """Generate a timestamped scan identifier (YYYYMMDD-HHMMSS-<6hex>)."""
    ts = now if now is not None else datetime.now(timezone.utc)
    return f"{ts.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"


def run_baseline_scan(
    target_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    snapshot: PassiveTargetSnapshot | None = None,
    catalog: TechnicalCWECatalog | None = None,
) -> ScanArtifact:
    """Execute passive OWASP WSTG baseline checks and return a normalized ScanArtifact."""
    active_catalog = catalog if catalog is not None else load_catalog()
    target_snapshot = (
        snapshot if snapshot is not None else collect_passive_snapshot(target_url, timeout=timeout)
    )

    now = datetime.now(timezone.utc)
    scan_id = generate_scan_id(now)

    findings = [
        *evaluate_header_checks(target_snapshot, active_catalog),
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
