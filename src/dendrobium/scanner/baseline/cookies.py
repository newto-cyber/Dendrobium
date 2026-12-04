"""Cookie security attribute checks (WSTG-SESS) with secret value redaction."""

from __future__ import annotations

from dataclasses import dataclass

from dendrobium.models.catalog import TechnicalCWECatalog
from dendrobium.models.scan import Finding
from dendrobium.scanner.baseline.probe import PassiveTargetSnapshot


@dataclass(frozen=True)
class ParsedCookieMeta:
    """Redacted Set-Cookie metadata storing only cookie name and security attributes."""

    name: str
    secure: bool
    httponly: bool
    samesite: str | None


def parse_set_cookie_headers(raw_cookies: tuple[str, ...]) -> list[ParsedCookieMeta]:
    """Parse raw Set-Cookie headers while discarding secret cookie values."""
    parsed: list[ParsedCookieMeta] = []
    for raw in raw_cookies:
        segments = [seg.strip() for seg in raw.split(";") if seg.strip()]
        if not segments:
            continue
        name_part, sep, _redacted_value = segments[0].partition("=")
        cookie_name = name_part.strip() if sep else segments[0].strip()
        if not cookie_name:
            cookie_name = "<unnamed>"

        secure = False
        httponly = False
        samesite: str | None = None
        for attr in segments[1:]:
            attr_key, eq, attr_val = attr.partition("=")
            key_lower = attr_key.strip().lower()
            if key_lower == "secure" and not eq:
                secure = True
            elif key_lower == "httponly" and not eq:
                httponly = True
            elif key_lower == "samesite":
                samesite = attr_val.strip().lower() if eq else ""
        parsed.append(
            ParsedCookieMeta(
                name=cookie_name,
                secure=secure,
                httponly=httponly,
                samesite=samesite,
            )
        )
    return parsed


def evaluate_cookie_checks(
    snapshot: PassiveTargetSnapshot, catalog: TechnicalCWECatalog
) -> list[Finding]:
    """Run all 3 passive Set-Cookie attribute checks (Secure, HttpOnly, SameSite)."""
    cookies = parse_set_cookie_headers(snapshot.raw_set_cookies)
    if not cookies:
        no_cookie_msg = "No Set-Cookie headers returned in response"
        return [
            catalog.create_finding(
                "SESS-COOKIE-SECURE", status="not_applicable", evidence=no_cookie_msg
            ),
            catalog.create_finding(
                "SESS-COOKIE-HTTPONLY", status="not_applicable", evidence=no_cookie_msg
            ),
            catalog.create_finding(
                "SESS-COOKIE-SAMESITE", status="not_applicable", evidence=no_cookie_msg
            ),
        ]

    names_all = ", ".join(c.name for c in cookies)

    missing_secure = [c.name for c in cookies if not c.secure]
    secure_finding = (
        catalog.create_finding(
            "SESS-COOKIE-SECURE",
            status="fail",
            evidence="Cookies missing Secure attribute: " + ", ".join(missing_secure),
        )
        if missing_secure
        else catalog.create_finding(
            "SESS-COOKIE-SECURE",
            status="pass",
            evidence=f"All cookies set Secure attribute ({names_all})",
        )
    )

    missing_httponly = [c.name for c in cookies if not c.httponly]
    httponly_finding = (
        catalog.create_finding(
            "SESS-COOKIE-HTTPONLY",
            status="fail",
            evidence="Cookies missing HttpOnly attribute: " + ", ".join(missing_httponly),
        )
        if missing_httponly
        else catalog.create_finding(
            "SESS-COOKIE-HTTPONLY",
            status="pass",
            evidence=f"All cookies set HttpOnly attribute ({names_all})",
        )
    )

    bad_samesite: list[str] = []
    for c in cookies:
        if c.samesite is None or c.samesite == "":
            bad_samesite.append(f"{c.name} (missing SameSite)")
        elif c.samesite == "none" and not c.secure:
            bad_samesite.append(f"{c.name} (SameSite=None without Secure)")
        elif c.samesite not in {"strict", "lax", "none"}:
            bad_samesite.append(f"{c.name} (invalid SameSite={c.samesite})")

    samesite_finding = (
        catalog.create_finding(
            "SESS-COOKIE-SAMESITE",
            status="fail",
            evidence="Cookies with missing or unsafe SameSite attribute: "
            + ", ".join(bad_samesite),
        )
        if bad_samesite
        else catalog.create_finding(
            "SESS-COOKIE-SAMESITE",
            status="pass",
            evidence=f"All cookies configure safe SameSite attributes ({names_all})",
        )
    )

    return [secure_finding, httponly_finding, samesite_finding]
