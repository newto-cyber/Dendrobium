"""Save, load, and list historical scan JSON artifacts."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from dendrobium.config.settings import load_settings
from dendrobium.models.scan import ScanArtifact, ScanMode


class ScanNotFoundError(Exception):
    """Raised when a requested historical scan artifact cannot be found or parsed."""


@dataclass(frozen=True)
class ScanSummary:
    """Compact summary of a persisted scan artifact for --history listings."""

    scan_id: str
    timestamp_utc: str
    target: str
    scan_mode: ScanMode
    fail_count: int
    pass_count: int
    path: Path


class ScanStore:
    """Filesystem repository managing persisted JSON scan artifacts."""

    def __init__(self, scans_dir: Path | None = None) -> None:
        self.scans_dir = scans_dir if scans_dir is not None else load_settings().storage.scans_dir

    def save(self, artifact: ScanArtifact) -> Path:
        """Persist a ScanArtifact to scans/<scan_id>.json and return the saved path."""
        self.scans_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.scans_dir / f"{artifact.scan_metadata.scan_id}.json"
        payload = json.dumps(artifact.to_dict(), indent=2, ensure_ascii=False) + "\n"
        out_path.write_text(payload, encoding="utf-8", newline="\n")
        return out_path

    def _read_artifact_file(self, path: Path) -> ScanArtifact:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            return ScanArtifact.from_dict(raw)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ScanNotFoundError(f"Invalid or unreadable scan artifact '{path}': {exc}") from exc

    def list_scans(self) -> list[ScanSummary]:
        """List all valid saved scan artifacts ordered from newest to oldest."""
        if not self.scans_dir.exists():
            return []
        summaries: list[ScanSummary] = []
        for path in self.scans_dir.glob("*.json"):
            try:
                artifact = self._read_artifact_file(path)
            except ScanNotFoundError:
                continue
            meta = artifact.scan_metadata
            fails = sum(1 for f in artifact.findings if f.status == "fail")
            passes = sum(1 for f in artifact.findings if f.status == "pass")
            summaries.append(
                ScanSummary(
                    scan_id=meta.scan_id,
                    timestamp_utc=meta.timestamp_utc,
                    target=meta.target,
                    scan_mode=meta.scan_mode,
                    fail_count=fails,
                    pass_count=passes,
                    path=path,
                )
            )
        summaries.sort(key=lambda s: (s.timestamp_utc, s.scan_id), reverse=True)
        return summaries

    def load(self, scan_reference: str | None = None, *, latest: bool = False) -> ScanArtifact:
        """Load a saved ScanArtifact by --latest, scan_id, or explicit JSON file path."""
        if latest:
            summaries = self.list_scans()
            if not summaries:
                raise ScanNotFoundError(
                    f"No saved scans found in '{self.scans_dir}'. Run a -b or -f scan first."
                )
            return self._read_artifact_file(summaries[0].path)

        if not scan_reference:
            raise ScanNotFoundError("Scan reference or --latest must be provided.")

        direct_path = Path(scan_reference)
        if direct_path.is_file():
            return self._read_artifact_file(direct_path)

        by_id = self.scans_dir / f"{scan_reference}.json"
        if by_id.is_file():
            return self._read_artifact_file(by_id)

        by_name = self.scans_dir / scan_reference
        if by_name.is_file():
            return self._read_artifact_file(by_name)

        for summary in self.list_scans():
            if summary.scan_id == scan_reference:
                return self._read_artifact_file(summary.path)

        raise ScanNotFoundError(f"Saved scan '{scan_reference}' was not found.")
