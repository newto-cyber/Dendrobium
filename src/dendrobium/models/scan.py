"""Finding, ScanMetadata, and ScanArtifact schemas."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

FindingStatus = Literal["fail", "pass", "not_applicable", "info"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
FindingSource = Literal["native", "zap", "nmap"]
ScanMode = Literal["baseline", "full"]

SCHEMA_VERSION = "1.0"
VALID_STATUSES: frozenset[str] = frozenset({"fail", "pass", "not_applicable", "info"})
VALID_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})
VALID_SOURCES: frozenset[str] = frozenset({"native", "zap", "nmap"})
VALID_SCAN_MODES: frozenset[str] = frozenset({"baseline", "full"})


@dataclass(frozen=True)
class Finding:
    """Normalized scanner finding mapped to OWASP WSTG and MITRE CWE."""

    wstg_id: str
    cwe_id: str
    title: str
    status: FindingStatus
    severity: SeverityLevel
    source: FindingSource
    evidence: str
    remediation: str
    check_id: str | None = None

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid finding status: {self.status}")
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid finding severity: {self.severity}")
        if self.source not in VALID_SOURCES:
            raise ValueError(f"Invalid finding source: {self.source}")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "wstg_id": self.wstg_id,
            "cwe_id": self.cwe_id,
            "title": self.title,
            "status": self.status,
            "severity": self.severity,
            "source": self.source,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }
        if self.check_id is not None:
            data["check_id"] = self.check_id
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        return cls(
            wstg_id=str(raw["wstg_id"]),
            cwe_id=str(raw["cwe_id"]),
            title=str(raw["title"]),
            status=raw["status"],
            severity=raw["severity"],
            source=raw["source"],
            evidence=str(raw["evidence"]),
            remediation=str(raw["remediation"]),
            check_id=str(raw["check_id"]) if raw.get("check_id") is not None else None,
        )


@dataclass(frozen=True)
class ScanMetadata:
    """Metadata describing how and when a scan was executed."""

    scan_id: str
    target: str
    scan_mode: ScanMode
    timestamp_utc: str
    checks_executed: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.scan_mode not in VALID_SCAN_MODES:
            raise ValueError(f"Invalid scan_mode: {self.scan_mode}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scan_mode": self.scan_mode,
            "timestamp_utc": self.timestamp_utc,
            "checks_executed": list(self.checks_executed),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ScanMetadata:
        return cls(
            scan_id=str(raw["scan_id"]),
            target=str(raw["target"]),
            scan_mode=raw["scan_mode"],
            timestamp_utc=str(raw["timestamp_utc"]),
            checks_executed=[str(item) for item in raw.get("checks_executed", [])],
        )


@dataclass(frozen=True)
class ScanArtifact:
    """Self-contained persisted scan result for immediate or historical evaluation."""

    scan_metadata: ScanMetadata
    findings: list[Finding] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scan_metadata": self.scan_metadata.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ScanArtifact:
        return cls(
            schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
            scan_metadata=ScanMetadata.from_dict(raw["scan_metadata"]),
            findings=[Finding.from_dict(item) for item in raw.get("findings", [])],
        )
