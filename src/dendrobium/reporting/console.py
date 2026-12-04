"""Standard and verbose (-v) terminal output formatters."""

from __future__ import annotations

import sys
from typing import TextIO

from dendrobium import __version__

BANNER = "█▀▄ █▀▀ █▄░█ █▀▄ █▀█ █▀█ █▄▄ █ █░█ █▀▄▀█\n█▄▀ ██▄ █░▀█ █▄▀ █▀▄ █▄█ █▄█ █ █▄█ █░▀░█"


def _ensure_utf8(stream: TextIO) -> None:
    """Configure stream for UTF-8 output when supported by the runtime."""
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def print_banner(stream: TextIO | None = None) -> None:
    """Print the Dendrobium startup banner safely across terminal encodings."""
    out = stream if stream is not None else sys.stdout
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
