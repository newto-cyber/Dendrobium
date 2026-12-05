"""Secure local storage for OWASP ZAP credentials using OS-native protection."""

from __future__ import annotations

import base64
from collections.abc import Mapping
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys

SCHEMA_VERSION = "1.0"
CREDENTIALS_FILENAME = "credentials.json"
WINDOWS_DPAPI_PROTECTION = "windows-dpapi"
POSIX_PERMS_PROTECTION = "file-permissions"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class CredentialStoreError(Exception):
    """Raised when stored ZAP credentials cannot be encrypted, decrypted, or parsed."""


@dataclass(frozen=True)
class StoredZapCredentials:
    """Decrypted OWASP ZAP credentials retrieved from local storage."""

    api_key: str
    base_url: str | None = None
    protection: str = WINDOWS_DPAPI_PROTECTION


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def default_credentials_path(
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Path:
    """Return the user-scoped credential file path outside the repository."""
    active_env = env if env is not None else os.environ
    override = active_env.get("DENDROBIUM_CREDENTIALS_PATH", "").strip()
    if override:
        return Path(override)

    active_platform = platform if platform is not None else sys.platform
    if active_platform == "win32":
        local_appdata = active_env.get("LOCALAPPDATA", "").strip()
        base = Path(local_appdata) if local_appdata else Path.home() / "AppData" / "Local"
        return base / "Dendrobium" / CREDENTIALS_FILENAME
    return Path.home() / ".dendrobium" / CREDENTIALS_FILENAME


def _get_dpapi_functions() -> tuple[object, object, object]:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise CredentialStoreError("Windows DPAPI is unavailable on this platform.")

    crypt32 = windll.crypt32
    kernel32 = windll.kernel32

    crypt_protect = crypt32.CryptProtectData
    crypt_protect.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt_protect.restype = ctypes.c_int

    crypt_unprotect = crypt32.CryptUnprotectData
    crypt_unprotect.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt_unprotect.restype = ctypes.c_int

    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    return crypt_protect, crypt_unprotect, local_free


def _dpapi_encrypt(plaintext: bytes) -> str:
    crypt_protect, _, local_free = _get_dpapi_functions()
    buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DataBlob(len(plaintext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DataBlob()

    ok = crypt_protect(  # type: ignore[operator]
        ctypes.byref(in_blob),
        "Dendrobium OWASP ZAP API Key",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.GetLastError() if hasattr(ctypes, "GetLastError") else 0
        raise CredentialStoreError(f"Windows DPAPI encryption failed (error code {err_code}).")

    try:
        ciphertext = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            local_free(ctypes.cast(out_blob.pbData, ctypes.c_void_p))  # type: ignore[operator]
    return base64.b64encode(ciphertext).decode("ascii")


def _dpapi_decrypt(ciphertext_b64: str) -> bytes:
    try:
        ciphertext = base64.b64decode(ciphertext_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise CredentialStoreError(f"Invalid encrypted ZAP credential payload: {exc}") from exc

    _, crypt_unprotect, local_free = _get_dpapi_functions()
    buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DataBlob(len(ciphertext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DataBlob()

    ok = crypt_unprotect(  # type: ignore[operator]
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.GetLastError() if hasattr(ctypes, "GetLastError") else 0
        raise CredentialStoreError(
            f"Windows DPAPI decryption failed (error code {err_code}). "
            "Credentials may have been created under a different Windows user or corrupted."
        )

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            local_free(ctypes.cast(out_blob.pbData, ctypes.c_void_p))  # type: ignore[operator]


def save_zap_credentials(
    api_key: str,
    *,
    base_url: str | None = None,
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, str]:
    """Save the OWASP ZAP API key (and optional URL) to user-scoped secure storage."""
    cleaned_key = api_key.strip()
    if not cleaned_key:
        raise CredentialStoreError("OWASP ZAP API key must not be empty.")

    cleaned_url = base_url.strip().rstrip("/") if base_url is not None else ""
    target_path = path if path is not None else default_credentials_path(env)

    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(target_path.parent, 0o700)
    except OSError as exc:
        raise CredentialStoreError(
            f"Unable to create credential directory '{target_path.parent}': {exc}"
        ) from exc

    zap_payload: dict[str, str] = {}
    if sys.platform == "win32":
        protection = WINDOWS_DPAPI_PROTECTION
        zap_payload["api_key_protected"] = _dpapi_encrypt(cleaned_key.encode("utf-8"))
    else:
        protection = POSIX_PERMS_PROTECTION
        zap_payload["api_key"] = cleaned_key

    if cleaned_url:
        zap_payload["base_url"] = cleaned_url

    payload = {
        "schema_version": SCHEMA_VERSION,
        "protection": protection,
        "zap": zap_payload,
    }

    try:
        target_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(target_path, 0o600)
    except OSError as exc:
        raise CredentialStoreError(
            f"Unable to write credentials file '{target_path}': {exc}"
        ) from exc

    return target_path, protection


def load_zap_credentials(
    *,
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> StoredZapCredentials | None:
    """Load and decrypt stored OWASP ZAP credentials, or return None if none are saved."""
    target_path = path if path is not None else default_credentials_path(env)
    if not target_path.is_file():
        return None

    try:
        raw = json.loads(target_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CredentialStoreError(
            f"Failed to parse stored credentials file '{target_path}': {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise CredentialStoreError(
            f"Stored credentials file '{target_path}' must contain a JSON object."
        )

    protection = str(raw.get("protection", "")).strip()
    zap_section = raw.get("zap")
    if not isinstance(zap_section, dict):
        raise CredentialStoreError(
            f"Stored credentials file '{target_path}' is missing a valid 'zap' object."
        )

    if protection == WINDOWS_DPAPI_PROTECTION:
        if sys.platform != "win32":
            raise CredentialStoreError(
                f"Credentials in '{target_path}' use Windows DPAPI and cannot be read on {sys.platform}."
            )
        protected_b64 = zap_section.get("api_key_protected")
        if not isinstance(protected_b64, str) or not protected_b64.strip():
            raise CredentialStoreError(
                f"Stored credentials file '{target_path}' is missing 'zap.api_key_protected'."
            )
        try:
            api_key = _dpapi_decrypt(protected_b64.strip()).decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise CredentialStoreError(
                f"Decrypted ZAP API key in '{target_path}' is not valid UTF-8: {exc}"
            ) from exc
    elif protection == POSIX_PERMS_PROTECTION:
        raw_key = zap_section.get("api_key")
        if not isinstance(raw_key, str):
            raise CredentialStoreError(
                f"Stored credentials file '{target_path}' is missing 'zap.api_key'."
            )
        api_key = raw_key.strip()
    else:
        raise CredentialStoreError(
            f"Unsupported credential protection mode '{protection}' in '{target_path}'."
        )

    if not api_key:
        return None

    raw_url = zap_section.get("base_url")
    cleaned_url = (
        str(raw_url).strip().rstrip("/") if isinstance(raw_url, str) and raw_url.strip() else None
    )

    return StoredZapCredentials(
        api_key=api_key,
        base_url=cleaned_url,
        protection=protection,
    )


def clear_zap_credentials(
    *,
    path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, bool]:
    """Delete the stored ZAP credentials file if present; return (path, removed)."""
    target_path = path if path is not None else default_credentials_path(env)
    if not target_path.exists():
        return target_path, False
    try:
        target_path.unlink()
    except OSError as exc:
        raise CredentialStoreError(
            f"Unable to remove credentials file '{target_path}': {exc}"
        ) from exc
    return target_path, True
