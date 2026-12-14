"""Headless OWASP ZAP daemon discovery and lifecycle management."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, TextIO
import urllib.error
import urllib.parse
import urllib.request

ProgressCallback = Callable[[str], None]
HttpGetCallable = Callable[[str, dict[str, str], float], bytes]
PopenCallable = Callable[..., Any]
PortPickerCallable = Callable[[], int]

_STARTUP_POLL_INTERVAL = 1.0
_SHUTDOWN_WAIT_TIMEOUT = 15.0


def _default_http_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
    if urllib.parse.urlsplit(url).scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, method="GET", headers=headers)  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read()


def find_zap_binary(
    binary_path: str = "",
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Locate the local OWASP ZAP launcher script/executable if installed."""
    cleaned = binary_path.strip()
    if cleaned:
        explicit = Path(cleaned)
        if explicit.is_file():
            return str(explicit)
        resolved = shutil.which(cleaned)
        return resolved if resolved else None

    active_platform = platform if platform is not None else sys.platform
    active_env = env if env is not None else os.environ

    if active_platform == "win32":
        for name in ("zap.bat", "zap"):
            on_path = shutil.which(name)
            if on_path:
                return on_path
        candidates: list[Path] = [
            Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
            Path(r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat"),
            Path(r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat"),
        ]
        local_appdata = active_env.get("LOCALAPPDATA", "").strip()
        if local_appdata:
            candidates.append(Path(local_appdata) / "Programs" / "ZAP" / "zap.bat")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        return None

    if active_platform == "darwin":
        on_path = shutil.which("zap.sh")
        if on_path:
            return on_path
        for candidate in (
            Path("/Applications/ZAP.app/Contents/Java/zap.sh"),
            Path("/Applications/OWASP ZAP.app/Contents/Java/zap.sh"),
        ):
            if candidate.is_file():
                return str(candidate)
        return None

    for name in ("zap.sh", "zaproxy", "zap"):
        on_path = shutil.which(name)
        if on_path:
            return on_path
    for candidate in (
        Path("/usr/share/zaproxy/zap.sh"),
        Path("/opt/zaproxy/zap.sh"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def pick_free_local_port() -> int:
    """Return an available ephemeral TCP port bound on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def build_zap_daemon_command(
    binary: str,
    *,
    port: int,
    api_key: str,
    zap_home_dir: Path,
) -> list[str]:
    """Build argument vector to launch OWASP ZAP headlessly bound to 127.0.0.1."""
    return [
        binary,
        "-daemon",
        "-host",
        "127.0.0.1",
        "-port",
        str(port),
        "-dir",
        str(zap_home_dir),
        "-config",
        f"api.key={api_key}",
        "-config",
        "start.checkForUpdates=false",
        "-config",
        "start.checkAddonUpdates=false",
    ]


class ManagedZapDaemon:
    """Context manager launching a temporary authenticated headless OWASP ZAP daemon."""

    def __init__(
        self,
        binary: str,
        *,
        startup_timeout: float = 90.0,
        request_timeout: float = 5.0,
        on_progress: ProgressCallback | None = None,
        popen_fn: PopenCallable | None = None,
        http_get: HttpGetCallable | None = None,
        port_picker: PortPickerCallable | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.binary = binary
        self.startup_timeout = startup_timeout
        self.request_timeout = request_timeout
        self._on_progress = on_progress
        self._popen = popen_fn if popen_fn is not None else subprocess.Popen
        self._http_get = http_get if http_get is not None else _default_http_get
        self._port_picker = port_picker if port_picker is not None else pick_free_local_port
        self._sleep = sleep_fn
        self._clock = clock_fn

        self.base_url: str = ""
        self.api_key: str = ""
        self.version: str = "unknown"

        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._log_path: Path | None = None
        self._log_fh: TextIO | None = None
        self._proc: Any = None
        self._started_notice_emitted = False

    def _emit(self, message: str) -> None:
        if self._on_progress is not None:
            self._on_progress(message)

    def _read_log_tail(self, max_lines: int = 8) -> str:
        if self._log_path is None or not self._log_path.is_file():
            return ""
        if self._log_fh is not None:
            try:
                self._log_fh.flush()
            except OSError:
                pass
        try:
            text = self._log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return " | ".join(lines[-max_lines:]) if lines else ""

    def __enter__(self) -> ManagedZapDaemon:
        from dendrobium.scanner.zap.client import ZapScannerError

        self._temp_dir = tempfile.TemporaryDirectory(prefix="dendrobium-zap-")
        temp_root = Path(self._temp_dir.name)
        zap_home = temp_root / "zap-home"
        zap_home.mkdir(parents=True, exist_ok=True)
        self._log_path = temp_root / "zap-daemon.log"
        self._log_fh = self._log_path.open("w", encoding="utf-8", errors="replace")

        port = self._port_picker()
        self.api_key = secrets.token_hex(16)
        self.base_url = f"http://127.0.0.1:{port}"
        cmd = build_zap_daemon_command(
            self.binary,
            port=port,
            api_key=self.api_key,
            zap_home_dir=zap_home,
        )

        self._emit(f"Starting headless OWASP ZAP daemon on {self.base_url}...")
        self._started_notice_emitted = True

        binary_path = Path(self.binary)
        cwd = str(binary_path.parent) if binary_path.is_file() else None
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

        try:
            self._proc = self._popen(
                cmd,
                cwd=cwd,
                stdout=self._log_fh,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
        except OSError as exc:
            self.stop()
            raise ZapScannerError(
                f"Failed to start headless OWASP ZAP daemon '{self.binary}': {exc}"
            ) from exc

        version_url = f"{self.base_url}/JSON/core/view/version/"
        headers = {"Accept": "application/json", "X-ZAP-API-Key": self.api_key}
        probe_timeout = min(2.0, self.request_timeout)
        deadline = self._clock() + self.startup_timeout

        while True:
            exit_code = self._proc.poll()
            if exit_code is not None:
                tail = self._read_log_tail()
                self.stop()
                suffix = f" Output: {tail}" if tail else ""
                raise ZapScannerError(
                    f"Headless OWASP ZAP daemon exited prematurely (code {exit_code}).{suffix}"
                )

            try:
                raw = self._http_get(version_url, headers, probe_timeout)
                payload = json.loads(raw.decode("utf-8"))
                if isinstance(payload, dict) and payload.get("version"):
                    self.version = str(payload["version"])
                    self._emit(
                        f"Headless OWASP ZAP daemon v{self.version} ready at {self.base_url}"
                    )
                    return self
            except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError):
                pass

            if self._clock() >= deadline:
                tail = self._read_log_tail()
                self.stop()
                suffix = f" Output: {tail}" if tail else ""
                raise ZapScannerError(
                    f"Timed out waiting for headless OWASP ZAP daemon at {self.base_url} "
                    f"after {self.startup_timeout:.0f}s.{suffix}"
                )

            self._sleep(_STARTUP_POLL_INTERVAL)

    def stop(self) -> None:
        """Gracefully shut down the managed ZAP daemon process and clean up temp state."""
        proc = self._proc
        if proc is not None:
            if self._started_notice_emitted:
                self._emit("Stopping temporary headless OWASP ZAP daemon...")
                self._started_notice_emitted = False

            if self.base_url and proc.poll() is None:
                shutdown_url = f"{self.base_url}/JSON/core/action/shutdown/"
                headers = {"Accept": "application/json", "X-ZAP-API-Key": self.api_key}
                try:
                    self._http_get(shutdown_url, headers, min(5.0, self.request_timeout))
                except (urllib.error.URLError, urllib.error.HTTPError, OSError):
                    pass

            if proc.poll() is None:
                try:
                    proc.wait(timeout=_SHUTDOWN_WAIT_TIMEOUT)
                except subprocess.TimeoutExpired:
                    pass

            if proc.poll() is None:
                if sys.platform == "win32":
                    taskkill = shutil.which("taskkill")
                    if taskkill:
                        subprocess.run(  # noqa: S603
                            [taskkill, "/T", "/F", "/PID", str(proc.pid)],
                            capture_output=True,
                            check=False,
                        )
                    else:
                        proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
            self._proc = None

        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except OSError:
                pass
            self._temp_dir = None

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
