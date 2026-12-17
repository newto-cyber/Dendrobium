"""Offline compiler for Dendrobium's Technical-to-CWE and CWE-to-Framework databases.

Combines authoritative upstream data with curated rules and writes two static
JSON files consumed at scan time (Dendrobium itself never calls these APIs):

  src/dendrobium/models/data/technical_cwe_db.json
  src/dendrobium/compliance/data/mappings.json

Upstream sources (snapshotted to scripts/.cache/ with SHA-256 in sources.lock.json):
  - OWASP WSTG v4.2 checklist         (valid WSTG test IDs)
  - OWASP ASVS 4.0.3 flat JSON         (official ASVS requirement -> CWE)
  - MITRE CWE XML (latest)             (CWE names and ChildOf hierarchy, view 1000)
  - OWASP ZAP alert metadata           (ZAP alert -> CWE, WSTG tag, risk)

Curated inputs (scripts/curation/):
  - native_checks.json     baseline checks, WSTG/CWE, severity, ZAP equivalents
  - severity_rules.json    ZAP risk mapping and critical promotion rule
  - compliance_rules.json  PCI-DSS 4.0.1 and ISO/IEC 27001:2022 rules, scoring weights

Usage:
  python scripts/build_databases.py            # use cache when present, else download
  python scripts/build_databases.py --refresh  # re-download all upstream sources
  python scripts/build_databases.py --offline  # never touch the network
  python scripts/build_databases.py --check    # build in memory, fail if outputs differ
"""

from __future__ import annotations

import argparse
from collections import Counter, deque
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
import urllib.parse
import urllib.request
from xml.etree import ElementTree
import zipfile

ROOT = Path(__file__).resolve().parent.parent
CURATION_DIR = ROOT / "scripts" / "curation"
CACHE_DIR = ROOT / "scripts" / ".cache"
LOCK_FILE = CACHE_DIR / "sources.lock.json"
TECH_DB_OUT = ROOT / "src" / "dendrobium" / "models" / "data" / "technical_cwe_db.json"
MAPPINGS_OUT = ROOT / "src" / "dendrobium" / "compliance" / "data" / "mappings.json"

SCHEMA_VERSION = "2.0"
USER_AGENT = "Dendrobium-DB-Builder/0.1 (+https://github.com/newto-cyber/Dendrobium)"
HTTP_TIMEOUT = 60

WSTG_REPO, WSTG_REF, WSTG_PATH = "OWASP/wstg", "v4.2", "checklist/checklist.json"
ASVS_REPO, ASVS_REF = "OWASP/ASVS", "master"
ASVS_PATH = "4.0/docs_en/OWASP Application Security Verification Standard 4.0.3-en.flat.json"
ZAP_REPO, ZAP_REF, ZAP_ALERT_DIR = "zaproxy/zaproxy-website", "main", "site/content/docs/alerts/"
CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OPENCRE_API_BASE = "https://www.opencre.org/rest/v1/all_cres"

CWE_RESEARCH_VIEW = "1000"
CWE_SIMPLIFIED_VIEW = "1003"
CWE_VIEW_OWASP_TOP10_2021 = "1344"
CWE_VIEW_TOP25_2025 = "1435"
WSTG_ID_RE = re.compile(r"^WSTG-[A-Z]{4}-\d{2}$")
VALID_SEVERITIES = ("info", "low", "medium", "high", "critical")


class BuildError(Exception):
    """Raised when upstream data or curated rules fail validation."""


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def cwe_key(raw: str | int | None) -> str | None:
    """Normalize '79', 79, 'cwe-79' into 'CWE-79'; return None for empty or invalid IDs."""
    if raw is None:
        return None
    text = str(raw).strip().upper()
    if text.startswith("CWE-"):
        text = text[4:]
    if not text.isdigit() or int(text) <= 0:
        return None
    return f"CWE-{int(text)}"


def cwe_sort_key(cwe_id: str) -> int:
    return int(cwe_id.split("-", 1)[1])


def control_sort_key(control_id: str) -> list[tuple[int, Any]]:
    return [
        (0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-]", control_id.lstrip("AV"))
    ]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------- #
# Source fetching and caching
# --------------------------------------------------------------------------- #


class SourceFetcher:
    """Downloads upstream sources once and snapshots them into scripts/.cache/."""

    def __init__(self, refresh: bool, offline: bool) -> None:
        self.refresh = refresh
        self.offline = offline
        self.lock: dict[str, Any] = load_json(LOCK_FILE) if LOCK_FILE.exists() else {}

    def _http_get(self, url: str) -> bytes:
        headers = {"User-Agent": USER_AGENT}
        token = os.environ.get("GITHUB_TOKEN")
        if token and url.startswith("https://api.github.com/"):
            headers["Authorization"] = f"Bearer {token}"
        if urllib.parse.urlsplit(url).scheme.lower() not in {"http", "https"}:
            raise BuildError(f"Unsupported URL scheme: {url}")
        req = urllib.request.Request(url, headers=headers)  # noqa: S310
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310
            return resp.read()

    def _github_commit(self, repo: str, ref: str) -> str:
        data = json.loads(self._http_get(f"https://api.github.com/repos/{repo}/commits/{ref}"))
        return str(data["sha"])

    def _raw_url(self, repo: str, commit: str, path: str) -> str:
        return f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.request.quote(path)}"

    def get(self, name: str, producer: Any) -> bytes:
        """Return cached bytes for name, or call producer() -> (bytes, lock_meta) and cache it."""
        cache_path = CACHE_DIR / name
        if cache_path.exists() and not self.refresh:
            data = cache_path.read_bytes()
            computed = sha256(data)
            recorded = self.lock.get(name, {}).get("sha256")
            if recorded and recorded != computed:
                raise BuildError(f"Cache file {name} does not match sources.lock.json checksum")
            if name not in self.lock:
                self.lock[name] = {"sha256": computed}
            return data
        if self.offline:
            raise BuildError(
                f"--offline set but cached source '{name}' is missing; run without --offline"
            )
        data, meta = producer()
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        cache_path.write_bytes(data)
        self.lock[name] = {**meta, "sha256": sha256(data)}
        return data

    def save_lock(self) -> None:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        LOCK_FILE.write_text(dump_json(self.lock), encoding="utf-8")

    # Individual sources ---------------------------------------------------- #

    def wstg_checklist(self) -> bytes:
        def produce() -> tuple[bytes, dict[str, Any]]:
            commit = self._github_commit(WSTG_REPO, WSTG_REF)
            url = self._raw_url(WSTG_REPO, commit, WSTG_PATH)
            return self._http_get(url), {
                "url": url,
                "repo": WSTG_REPO,
                "ref": WSTG_REF,
                "commit": commit,
            }

        return self.get("wstg_v4.2_checklist.json", produce)

    def asvs_flat(self) -> bytes:
        def produce() -> tuple[bytes, dict[str, Any]]:
            commit = self._github_commit(ASVS_REPO, ASVS_REF)
            url = self._raw_url(ASVS_REPO, commit, ASVS_PATH)
            return self._http_get(url), {
                "url": url,
                "repo": ASVS_REPO,
                "ref": ASVS_REF,
                "commit": commit,
            }

        return self.get("asvs_4.0.3_flat.json", produce)

    def cwe_zip(self) -> bytes:
        def produce() -> tuple[bytes, dict[str, Any]]:
            return self._http_get(CWE_ZIP_URL), {"url": CWE_ZIP_URL}

        return self.get("cwec_latest.xml.zip", produce)

    def zap_alerts(self) -> bytes:
        def produce() -> tuple[bytes, dict[str, Any]]:
            commit = self._github_commit(ZAP_REPO, ZAP_REF)
            tree = json.loads(
                self._http_get(
                    f"https://api.github.com/repos/{ZAP_REPO}/git/trees/{commit}?recursive=1"
                )
            )
            if tree.get("truncated"):
                raise BuildError("GitHub tree listing for ZAP website was truncated")
            paths = sorted(
                t["path"]
                for t in tree["tree"]
                if t["type"] == "blob"
                and t["path"].startswith(ZAP_ALERT_DIR)
                and t["path"].endswith(".md")
            )
            if not paths:
                raise BuildError("No ZAP alert documents found upstream")

            def fetch(path: str) -> dict[str, Any]:
                text = self._http_get(self._raw_url(ZAP_REPO, commit, path)).decode(
                    "utf-8", "replace"
                )
                return {"path": path, "front_matter": parse_front_matter(text)}

            with ThreadPoolExecutor(max_workers=16) as pool:
                docs = list(pool.map(fetch, paths))
            payload = json.dumps({"commit": commit, "documents": docs}, indent=1).encode("utf-8")
            meta = {"repo": ZAP_REPO, "ref": ZAP_REF, "commit": commit, "documents": len(docs)}
            return payload, meta

        return self.get("zap_alerts.json", produce)

    def opencre_all_cres(self) -> bytes:
        def fetch_page(page: int) -> dict[str, Any]:
            return json.loads(self._http_get(f"{OPENCRE_API_BASE}?page={page}&limit=20"))

        def produce() -> tuple[bytes, dict[str, Any]]:
            first = fetch_page(1)
            total_pages = int(first.get("total_pages", 1))
            cres = list(first.get("data", []))
            if total_pages > 1:
                with ThreadPoolExecutor(max_workers=6) as pool:
                    for page_payload in pool.map(fetch_page, range(2, total_pages + 1)):
                        cres.extend(page_payload.get("data", []))
            payload = json.dumps({"pages": total_pages, "cres": cres}, indent=1).encode("utf-8")
            meta = {"url": OPENCRE_API_BASE, "pages": total_pages, "cres": len(cres)}
            return payload, meta

        return self.get("opencre_all_cres.json", produce)


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #


def _yaml_scalar(value: str) -> Any:
    if value == "[]":
        return []
    if value.startswith('"'):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value.strip('"')
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def parse_front_matter(text: str) -> dict[str, Any]:
    """Parse the flat YAML front matter used by ZAP alert docs (top-level scalars and string lists)."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    data: dict[str, Any] = {}
    list_key: str | None = None
    for line in text[3:end].splitlines():
        if not line.strip():
            continue
        if line[0] in " \t":
            item = line.strip()
            if list_key is not None and item.startswith("- "):
                data[list_key].append(str(_yaml_scalar(item[2:].strip())))
            continue
        list_key = None
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if value == "":
            data[key] = []
            list_key = key
        else:
            data[key] = _yaml_scalar(value)
    return data


def parse_wstg(raw: bytes) -> dict[str, str]:
    """Return {wstg_id: test name} from the WSTG checklist."""
    data = json.loads(raw)
    tests: dict[str, str] = {}
    for category in data["categories"].values():
        for test in category["tests"]:
            tests[str(test["id"]).strip()] = str(test["name"]).strip()
    if not tests:
        raise BuildError("WSTG checklist contains no tests")
    return tests


@dataclass
class AsvsRequirement:
    req_id: str
    chapter: str
    description: str
    min_level: int
    cwe_ids: list[str]


_MD_LINK_RE = re.compile(r"\s*\(\[[^\]]*\]\([^)]*\)\)|\[([^\]]*)\]\([^)]*\)")


def parse_asvs(raw: bytes) -> list[AsvsRequirement]:
    rows = json.loads(raw)["requirements"]
    reqs: list[AsvsRequirement] = []
    for row in rows:
        levels = [
            lvl
            for lvl, col in ((1, "level1"), (2, "level2"), (3, "level3"))
            if str(row.get(col, "")).strip()
        ]
        if not levels:
            continue
        cwes = [
            c for c in (cwe_key(tok) for tok in re.findall(r"\d+", str(row.get("cwe", "")))) if c
        ]
        desc = _MD_LINK_RE.sub(lambda m: m.group(1) or "", str(row["req_description"])).strip()
        reqs.append(
            AsvsRequirement(
                req_id=str(row["req_id"]).strip(),
                chapter=str(row["chapter_name"]).strip(),
                description=desc,
                min_level=min(levels),
                cwe_ids=cwes,
            )
        )
    return reqs


@dataclass
class CweEntry:
    cwe_id: str
    name: str
    kind: str
    status: str
    abstraction: str | None
    parents: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    mapping_usage: str = ""


_OWASP_CODE_RE = re.compile(r"\b(A\d{2})\b")


def parse_cwe(
    zip_bytes: bytes,
) -> tuple[dict[str, CweEntry], dict[str, str], dict[str, Any]]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        xml_names = [n for n in zf.namelist() if n.endswith(".xml")]
        if len(xml_names) != 1:
            raise BuildError(f"Unexpected CWE archive contents: {zf.namelist()}")
        xml_bytes = zf.read(xml_names[0])
    root = ElementTree.fromstring(xml_bytes)  # noqa: S314
    ns_match = re.match(r"\{(.*)\}", root.tag)
    ns = {"c": ns_match.group(1)} if ns_match else {}
    prefix = "c:" if ns else ""
    meta = {
        "version": root.attrib.get("Version", ""),
        "date": root.attrib.get("Date", ""),
        "file": xml_names[0],
    }
    entries: dict[str, CweEntry] = {}
    for weakness in root.iterfind(f".//{prefix}Weaknesses/{prefix}Weakness", ns):
        cid = f"CWE-{weakness.attrib['ID']}"
        view1000_primary: list[str] = []
        view1000_secondary: list[str] = []
        view1003_parents: list[str] = []
        for rel in weakness.iterfind(f"{prefix}Related_Weaknesses/{prefix}Related_Weakness", ns):
            if rel.attrib.get("Nature") != "ChildOf":
                continue
            target = f"CWE-{rel.attrib['CWE_ID']}"
            view_id = rel.attrib.get("View_ID")
            if view_id == CWE_RESEARCH_VIEW:
                (
                    view1000_primary
                    if rel.attrib.get("Ordinal") == "Primary"
                    else view1000_secondary
                ).append(target)
            elif view_id == CWE_SIMPLIFIED_VIEW:
                view1003_parents.append(target)
        parents = list(dict.fromkeys(view1000_primary + view1000_secondary)) or list(
            dict.fromkeys(view1003_parents)
        )
        usage_el = weakness.find(f"{prefix}Mapping_Notes/{prefix}Usage", ns)
        usage = usage_el.text.strip() if usage_el is not None and usage_el.text else ""
        entries[cid] = CweEntry(
            cwe_id=cid,
            name=weakness.attrib.get("Name", ""),
            kind="weakness",
            status=weakness.attrib.get("Status", ""),
            abstraction=weakness.attrib.get("Abstraction"),
            parents=parents,
            mapping_usage=usage,
        )
    for cat_xpath in (
        f".//{prefix}Categories/{prefix}Category",
        f".//{prefix}Groupings/{prefix}Grouping",
    ):
        for category in root.iterfind(cat_xpath, ns):
            cid = f"CWE-{category.attrib['ID']}"
            members = list(
                dict.fromkeys(
                    f"CWE-{rel.attrib['CWE_ID']}"
                    for rel in category.iterfind(f"{prefix}Relationships/{prefix}Has_Member", ns)
                    if rel.attrib.get("CWE_ID")
                )
            )
            usage_el = category.find(f"{prefix}Mapping_Notes/{prefix}Usage", ns)
            usage = usage_el.text.strip() if usage_el is not None and usage_el.text else ""
            entries[cid] = CweEntry(
                cwe_id=cid,
                name=category.attrib.get("Name", ""),
                kind="category",
                status=category.attrib.get("Status", ""),
                abstraction=None,
                members=members,
                mapping_usage=usage,
            )

    view_members: dict[str, list[str]] = {}
    for view in root.iterfind(f".//{prefix}Views/{prefix}View", ns):
        vid = view.attrib.get("ID", "")
        if vid in {CWE_VIEW_OWASP_TOP10_2021, CWE_VIEW_TOP25_2025}:
            view_members[vid] = list(
                dict.fromkeys(
                    f"CWE-{rel.attrib['CWE_ID']}"
                    for rel in view.iterfind(f"{prefix}Members/{prefix}Has_Member", ns)
                    if rel.attrib.get("CWE_ID")
                )
            )

    owasp_top10_map: dict[str, set[str]] = {}
    for cat_id in view_members.get(CWE_VIEW_OWASP_TOP10_2021, []):
        cat_entry = entries.get(cat_id)
        if cat_entry is None:
            continue
        match = _OWASP_CODE_RE.search(cat_entry.name)
        if not match:
            continue
        label = f"{match.group(1)}:2021"
        for member_id in cat_entry.members:
            if member_id in entries:
                owasp_top10_map.setdefault(member_id, set()).add(label)

    cwe_top25 = sorted(
        {cid for cid in view_members.get(CWE_VIEW_TOP25_2025, []) if cid in entries},
        key=cwe_sort_key,
    )
    views_meta = {
        "owasp_top10_2021": {cid: sorted(labels) for cid, labels in owasp_top10_map.items()},
        "cwe_top25_2025": cwe_top25,
    }
    if len(entries) < 500:
        raise BuildError(f"CWE catalog unexpectedly small ({len(entries)} entries)")
    return entries, meta, views_meta


@dataclass
class OpenCreCrosswalk:
    cre_count: int
    cwe_to_cres: dict[str, set[str]]
    cwe_to_asvs: dict[str, set[str]]
    cwe_to_iso27001: dict[str, set[str]]
    wstg_to_asvs: dict[str, set[str]]
    wstg_to_iso27001: dict[str, set[str]]


def _normalize_iso_section(raw_section_id: str) -> str:
    clean = raw_section_id.strip()
    if not clean:
        return ""
    return clean if clean.startswith("A.") else f"A.{clean}"


def parse_opencre(
    raw: bytes,
    *,
    asvs_ids: set[str],
    valid_wstg: dict[str, str],
    valid_iso: set[str],
) -> OpenCreCrosswalk:
    payload = json.loads(raw)
    cres = payload.get("cres", [])
    cwe_to_cres: dict[str, set[str]] = {}
    cwe_to_asvs: dict[str, set[str]] = {}
    cwe_to_iso27001: dict[str, set[str]] = {}
    wstg_to_asvs: dict[str, set[str]] = {}
    wstg_to_iso27001: dict[str, set[str]] = {}

    for cre in cres:
        cre_id = str(cre.get("id") or "").strip()
        cwes: set[str] = set()
        wstgs: set[str] = set()
        asvs: set[str] = set()
        isos: set[str] = set()

        for lk in cre.get("links", []):
            if lk.get("ltype") != "Linked To":
                continue
            doc = lk.get("document", {})
            if doc.get("doctype") != "Standard":
                continue
            name = str(doc.get("name") or "")
            sid = str(doc.get("sectionID") or "").strip()
            sec = str(doc.get("section") or "").strip()
            if name == "CWE":
                cid = cwe_key(sid)
                if cid is not None:
                    cwes.add(cid)
            elif name == "OWASP Web Security Testing Guide (WSTG)":
                if sec in valid_wstg:
                    wstgs.add(sec)
            elif name == "ASVS":
                if sid in asvs_ids:
                    asvs.add(sid)
            elif name == "ISO 27001":
                iso_id = _normalize_iso_section(sid)
                if iso_id in valid_iso:
                    isos.add(iso_id)

        for cid in cwes:
            if cre_id:
                cwe_to_cres.setdefault(cid, set()).add(cre_id)
            if asvs:
                cwe_to_asvs.setdefault(cid, set()).update(asvs)
            if isos:
                cwe_to_iso27001.setdefault(cid, set()).update(isos)
        for wid in wstgs:
            if asvs:
                wstg_to_asvs.setdefault(wid, set()).update(asvs)
            if isos:
                wstg_to_iso27001.setdefault(wid, set()).update(isos)

    return OpenCreCrosswalk(
        cre_count=len(cres),
        cwe_to_cres=cwe_to_cres,
        cwe_to_asvs=cwe_to_asvs,
        cwe_to_iso27001=cwe_to_iso27001,
        wstg_to_asvs=wstg_to_asvs,
        wstg_to_iso27001=wstg_to_iso27001,
    )


@dataclass
class ZapRule:
    alert_ref: str
    plugin_id: str
    name: str
    scan_type: str
    status: str
    zap_risk: str
    cwe_id: str
    wstg_ids: list[str]
    owasp_top10_2021: list[str]


def parse_zap(raw: bytes, risk_map: dict[str, str]) -> tuple[list[ZapRule], str, list[str]]:
    payload = json.loads(raw)
    rules: list[ZapRule] = []
    skipped: list[str] = []
    for doc in payload["documents"]:
        fm = doc["front_matter"]
        if fm.get("type") != "alert":
            continue
        raw_alert_id = fm.get("alertid")
        alert_ref = str(raw_alert_id).strip() if isinstance(raw_alert_id, (str, int)) else ""
        cwe = cwe_key(fm.get("cwe"))
        raw_risk = fm.get("risk")
        risk = str(raw_risk).strip() if isinstance(raw_risk, str) else ""
        if not alert_ref or cwe is None or not risk:
            skipped.append(alert_ref or doc["path"])
            continue
        if risk not in risk_map:
            raise BuildError(f"ZAP alert {alert_ref} has unknown risk '{risk}'")
        raw_tags = fm.get("alerttags", [])
        tags = (
            [str(t) for t in raw_tags if isinstance(t, str)] if isinstance(raw_tags, list) else []
        )
        wstg = sorted({"WSTG-" + t[len("WSTG-v42-") :] for t in tags if t.startswith("WSTG-v42-")})
        top10 = sorted({t for t in tags if t.startswith("OWASP_2021_")})
        rules.append(
            ZapRule(
                alert_ref=alert_ref,
                plugin_id=alert_ref.split("-", 1)[0],
                name=str(fm.get("title", "")).strip(),
                scan_type=str(fm.get("alerttype", "")).strip().lower(),
                status=str(fm.get("status", "")).strip().lower(),
                zap_risk=risk,
                cwe_id=cwe,
                wstg_ids=wstg,
                owasp_top10_2021=top10,
            )
        )
    rules.sort(
        key=lambda r: [(0, int(p)) if p.isdigit() else (1, p) for p in r.alert_ref.split("-")]
    )
    return rules, str(payload["commit"]), skipped


# --------------------------------------------------------------------------- #
# CWE graph utilities
# --------------------------------------------------------------------------- #


class CweGraph:
    def __init__(
        self,
        entries: dict[str, CweEntry],
        aliases: dict[str, str] | None = None,
    ) -> None:
        self.entries = entries
        self.aliases = dict(aliases or {})
        self._ancestor_cache: dict[str, set[str]] = {}

    def __contains__(self, cwe_id: str) -> bool:
        return cwe_id in self.entries

    def canonical(self, cwe_id: str) -> str:
        return self.aliases.get(cwe_id, cwe_id)

    def members_of(self, cwe_id: str) -> list[str]:
        entry = self.entries.get(cwe_id)
        return list(entry.members) if entry is not None else []

    def ancestors(self, cwe_id: str) -> set[str]:
        """All ancestors via ChildOf (including alias target), excluding cwe_id."""
        if cwe_id in self._ancestor_cache:
            return self._ancestor_cache[cwe_id]
        seen: set[str] = set()
        start = self.canonical(cwe_id)
        stack = list(self.entries[start].parents) if start in self.entries else []
        if start != cwe_id:
            seen.add(start)
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            if node in self.entries:
                stack.extend(self.entries[node].parents)
        self._ancestor_cache[cwe_id] = seen
        return seen

    def ancestors_by_depth(self, cwe_id: str, max_depth: int) -> list[tuple[int, str]]:
        """Breadth-first ancestors (primary parent first) up to max_depth."""
        start = self.canonical(cwe_id)
        out: list[tuple[int, str]] = []
        seen = {cwe_id, start}
        queue: deque[tuple[int, str]] = deque(
            (1, p) for p in self.entries.get(start, CweEntry("", "", "", "", None)).parents
        )
        while queue:
            depth, node = queue.popleft()
            if node in seen or depth > max_depth:
                continue
            seen.add(node)
            out.append((depth, node))
            if node in self.entries:
                queue.extend((depth + 1, p) for p in self.entries[node].parents)
        return out

    def is_self_or_descendant(self, cwe_id: str, roots: Iterable[str]) -> bool:
        roots = set(roots)
        canon = self.canonical(cwe_id)
        return cwe_id in roots or canon in roots or bool(self.ancestors(cwe_id) & roots)


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #


@dataclass
class BuildReport:
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


def validate_curated_checks(
    native: list[dict[str, Any]],
    active: list[dict[str, Any]],
    nmap: list[dict[str, Any]],
    wstg: dict[str, str],
    graph: CweGraph,
    zap_rules: list[ZapRule],
    report: BuildReport,
) -> None:
    zap_by_plugin: dict[str, list[ZapRule]] = {}
    for rule in zap_rules:
        zap_by_plugin.setdefault(rule.plugin_id, []).append(rule)
    seen: set[str] = set()
    for chk in [*native, *active, *nmap]:
        cid = chk["check_id"]
        if cid in seen:
            report.errors.append(f"Duplicate curated check_id {cid}")
        seen.add(cid)
        if chk["wstg_id"] not in wstg:
            report.errors.append(f"{cid}: WSTG ID {chk['wstg_id']} does not exist in WSTG v4.2")
        if chk["cwe_id"] not in graph:
            report.errors.append(f"{cid}: CWE {chk['cwe_id']} does not exist in MITRE CWE")
        if chk["default_severity"] not in VALID_SEVERITIES:
            report.errors.append(f"{cid}: invalid default_severity {chk['default_severity']}")
        for esc in chk.get("escalations", []):
            if esc["severity"] not in VALID_SEVERITIES:
                report.errors.append(f"{cid}: invalid escalation severity {esc['severity']}")
        for plugin in chk.get("zap_alert_ids", []):
            matches = zap_by_plugin.get(plugin)
            if not matches:
                report.errors.append(
                    f"{cid}: ZAP alert ID {plugin} not found in ZAP alert metadata"
                )
                continue
            zap_wstg = sorted({w for m in matches for w in m.wstg_ids})
            zap_cwe = sorted({m.cwe_id for m in matches})
            if zap_wstg and chk["wstg_id"] not in zap_wstg:
                report.warnings.append(
                    f"{cid}: WSTG {chk['wstg_id']} differs from ZAP {plugin} tags {zap_wstg}"
                )
            if chk["cwe_id"] not in zap_cwe:
                report.warnings.append(
                    f"{cid}: CWE {chk['cwe_id']} differs from ZAP {plugin} CWE {zap_cwe}"
                )


def _format_curated_check(
    chk: dict[str, Any], wstg: dict[str, str], scan_scope: str
) -> dict[str, Any]:
    return {
        "check_id": chk["check_id"],
        "module": chk["module"],
        "scan_scope": scan_scope,
        "wstg_id": chk["wstg_id"],
        "wstg_name": wstg.get(chk["wstg_id"], ""),
        "wstg_category": chk["wstg_id"].split("-")[1],
        "cwe_id": chk["cwe_id"],
        "title": chk["title"],
        "default_severity": chk["default_severity"],
        "escalations": chk.get("escalations", []),
        "default_remediation": chk["default_remediation"],
        "zap_alert_ids": chk.get("zap_alert_ids", []),
    }


def build_technical_db(
    native: list[dict[str, Any]],
    active: list[dict[str, Any]],
    nmap: list[dict[str, Any]],
    severity_rules: dict[str, Any],
    compliance: dict[str, Any],
    asvs: list[AsvsRequirement],
    wstg: dict[str, str],
    graph: CweGraph,
    zap_rules: list[ZapRule],
    opencre: OpenCreCrosswalk,
    views_meta: dict[str, Any],
    sources: dict[str, Any],
    report: BuildReport,
) -> dict[str, Any]:
    risk_map: dict[str, str] = severity_rules["zap_risk_map"]
    promo = severity_rules["critical_promotion"]
    for root in promo["cwe_roots"]:
        if root not in graph:
            report.errors.append(f"severity_rules: critical root {root} not in MITRE CWE")

    def critical_eligible(cwe_id: str) -> bool:
        return graph.is_self_or_descendant(cwe_id, promo["cwe_roots"])

    # WSTG evidence per CWE: curated checks weigh more than ZAP tags.
    wstg_votes: dict[str, Counter[str]] = {}
    for chk in [*native, *active, *nmap]:
        wstg_votes.setdefault(chk["cwe_id"], Counter())[chk["wstg_id"]] += 3
    for rule in zap_rules:
        for w in rule.wstg_ids:
            if w not in wstg:
                report.warnings.append(
                    f"ZAP {rule.alert_ref}: tag {w} not in WSTG v4.2 checklist; ignored"
                )
                continue
            wstg_votes.setdefault(rule.cwe_id, Counter())[w] += 1

    unknown_zap_cwes = sorted(
        {r.cwe_id for r in zap_rules if r.cwe_id not in graph}, key=cwe_sort_key
    )
    for cid in unknown_zap_cwes:
        report.warnings.append(f"ZAP references {cid}, which is absent from MITRE CWE")

    # Include all MITRE weaknesses plus any referenced/aliased Groupings.
    seed_cwes: set[str] = {cid for cid, entry in graph.entries.items() if entry.kind == "weakness"}
    seed_cwes.update(chk["cwe_id"] for chk in [*native, *active, *nmap])
    seed_cwes.update(r.cwe_id for r in zap_rules if r.cwe_id in graph)
    seed_cwes.update(cid for req in asvs for cid in req.cwe_ids if cid in graph)
    seed_cwes.update(c for c in promo["cwe_roots"] if c in graph)
    for alias_src, alias_dst in graph.aliases.items():
        if alias_src in graph:
            seed_cwes.add(alias_src)
        if alias_dst in graph:
            seed_cwes.add(alias_dst)
    for fw in compliance["frameworks"].values():
        for rule in fw["rules"]:
            seed_cwes.update(
                c for c in rule.get("cwe_ids", []) + rule.get("cwe_roots", []) if c in graph
            )
    included_cwes: set[str] = set(seed_cwes)
    for cid in seed_cwes:
        included_cwes.update(a for a in graph.ancestors(cid) if a in graph)

    owasp_view_map: dict[str, list[str]] = views_meta.get("owasp_top10_2021", {})
    top25_list: list[str] = list(views_meta.get("cwe_top25_2025", []))
    top25_set = set(top25_list)

    cwe_catalog: dict[str, Any] = {}
    for cid in sorted(included_cwes, key=cwe_sort_key):
        entry = graph.entries[cid]
        item: dict[str, Any] = {"name": entry.name, "type": entry.kind, "status": entry.status}
        if entry.abstraction:
            item["abstraction"] = entry.abstraction
        if entry.parents:
            item["parents"] = entry.parents
        if entry.members:
            item["members"] = [m for m in entry.members if m in included_cwes]
        if entry.mapping_usage:
            item["mapping_usage"] = entry.mapping_usage
        canon = graph.aliases.get(cid)
        if canon:
            item["canonical_cwe"] = canon
        votes = wstg_votes.get(cid)
        if votes:
            item["wstg_ids"] = [w for w, _ in sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))]
        if cid in owasp_view_map:
            item["owasp_top10_2021"] = owasp_view_map[cid]
        if cid in top25_set:
            item["cwe_top25"] = True
        if cid in opencre.cwe_to_cres:
            item["cre_ids"] = sorted(opencre.cwe_to_cres[cid])
        if entry.kind == "weakness" and critical_eligible(cid):
            item["critical_eligible"] = True
        cwe_catalog[cid] = item

    native_out = [_format_curated_check(chk, wstg, "baseline") for chk in native]
    active_out = [_format_curated_check(chk, wstg, "full") for chk in active]
    nmap_out = [_format_curated_check(chk, wstg, "baseline") for chk in nmap]

    zap_out = []
    for rule in zap_rules:
        item = {
            "alert_ref": rule.alert_ref,
            "plugin_id": rule.plugin_id,
            "name": rule.name,
            "scan_type": rule.scan_type,
            "status": rule.status,
            "zap_risk": rule.zap_risk,
            "severity": risk_map[rule.zap_risk],
            "cwe_id": rule.cwe_id,
            "wstg_ids": [w for w in rule.wstg_ids if w in wstg],
            "owasp_top10_2021": rule.owasp_top10_2021,
        }
        if (
            rule.cwe_id in graph
            and critical_eligible(rule.cwe_id)
            and rule.zap_risk == promo["required_zap_risk"]
        ):
            item["critical_eligible"] = True
        zap_out.append(item)

    report.stats["native_checks"] = len(native_out)
    report.stats["active_checks"] = len(active_out)
    report.stats["nmap_checks"] = len(nmap_out)
    report.stats["zap_rules"] = len(zap_out)
    report.stats["zap_rules_with_wstg"] = sum(1 for z in zap_out if z["wstg_ids"])
    report.stats["cwe_entries"] = len(cwe_catalog)
    report.stats["cwe_with_wstg"] = sum(1 for v in cwe_catalog.values() if "wstg_ids" in v)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/build_databases.py",
        "sources": sources,
        "wstg": {"version": "4.2", "tests": dict(sorted(wstg.items()))},
        "mitre_views": {
            "owasp_top10_2021_view": CWE_VIEW_OWASP_TOP10_2021,
            "cwe_top25_view": CWE_VIEW_TOP25_2025,
            "cwe_top25_2025": top25_list,
        },
        "severity_model": {
            "levels": severity_rules["levels"],
            "zap_risk_map": risk_map,
            "critical_promotion": {
                "cwe_roots": promo["cwe_roots"],
                "required_zap_risk": promo["required_zap_risk"],
                "min_confidence": promo["min_confidence"],
                "confidence_order": promo["confidence_order"],
            },
        },
        "native_checks": native_out,
        "active_checks": active_out,
        "nmap_checks": nmap_out,
        "zap_rules": zap_out,
        "cwe_catalog": cwe_catalog,
    }


def build_mappings(
    native: list[dict[str, Any]],
    active: list[dict[str, Any]],
    nmap: list[dict[str, Any]],
    compliance: dict[str, Any],
    asvs: list[AsvsRequirement],
    graph: CweGraph,
    zap_rules: list[ZapRule],
    opencre: OpenCreCrosswalk,
    sources: dict[str, Any],
    report: BuildReport,
) -> dict[str, Any]:
    all_curated = [*native, *active, *nmap]
    max_depth = int(compliance["scoring"]["inheritance_max_depth"])
    frameworks_cfg = compliance["frameworks"]

    for alias_src, alias_dst in compliance.get("cwe_aliases", {}).items():
        if alias_src not in graph:
            report.errors.append(f"cwe_aliases source {alias_src} not in MITRE CWE")
        if alias_dst not in graph:
            report.errors.append(f"cwe_aliases target {alias_dst} not in MITRE CWE")

    # Validate curated rules.
    for fw_key, fw in frameworks_cfg.items():
        for rule in fw["rules"]:
            if rule["control"] not in fw["controls"]:
                report.errors.append(
                    f"{fw_key}: rule references undefined control {rule['control']}"
                )
            for cid in (
                rule.get("cwe_ids", []) + rule.get("cwe_roots", []) + rule.get("exclude_roots", [])
            ):
                if cid not in graph:
                    report.errors.append(
                        f"{fw_key}: rule {rule['control']} references unknown {cid}"
                    )
    # Direct ASVS mappings from official data.
    asvs_direct: dict[str, set[str]] = {}
    asvs_by_id = {r.req_id: r for r in asvs}
    for req in asvs:
        for cid in req.cwe_ids:
            asvs_direct.setdefault(cid, set()).add(req.req_id)

    for chk in all_curated:
        for fw_key, controls in chk.get("extra_controls", {}).items():
            if fw_key == "asvs":
                for ctrl in controls:
                    if ctrl not in asvs_by_id:
                        report.errors.append(
                            f"{chk['check_id']}: extra ASVS control {ctrl} undefined"
                        )
                continue
            if fw_key not in frameworks_cfg:
                report.errors.append(
                    f"{chk['check_id']}: extra_controls references unknown framework {fw_key}"
                )
                continue
            for ctrl in controls:
                if ctrl not in frameworks_cfg[fw_key]["controls"]:
                    report.errors.append(
                        f"{chk['check_id']}: extra control {ctrl} undefined in {fw_key}"
                    )

    def curated_direct(fw_key: str, cid: str) -> set[str]:
        out: set[str] = set()
        if cid not in graph:
            return out
        for rule in frameworks_cfg[fw_key]["rules"]:
            if cid in rule.get("cwe_ids", []):
                out.add(rule["control"])
                continue
            roots = rule.get("cwe_roots", [])
            if roots and graph.is_self_or_descendant(cid, roots):
                if not graph.is_self_or_descendant(cid, rule.get("exclude_roots", [])):
                    out.add(rule["control"])
        return out

    def direct_with_prov(fw_key: str, cid: str) -> tuple[set[str], str]:
        if fw_key == "asvs":
            official = set(asvs_direct.get(cid, set()))
            if official:
                return official, "direct"
            cre_ctrls = set(opencre.cwe_to_asvs.get(cid, set()))
            return cre_ctrls, ("opencre" if cre_ctrls else "")
        if fw_key == "iso27001":
            curated = curated_direct("iso27001", cid)
            cre_iso = set(opencre.cwe_to_iso27001.get(cid, set()))
            combined = curated | cre_iso
            if curated and cre_iso:
                prov = "curated+opencre"
            elif cre_iso:
                prov = "opencre"
            elif curated:
                prov = "direct"
            else:
                prov = ""
            return combined, prov
        curated = curated_direct(fw_key, cid)
        return curated, ("direct" if curated else "")

    def resolve(fw_key: str, cid: str) -> tuple[list[str], str | None]:
        found, prov = direct_with_prov(fw_key, cid)
        if found:
            return sorted(found, key=control_sort_key), prov
        canon = graph.canonical(cid)
        if canon != cid:
            found_canon, _ = direct_with_prov(fw_key, canon)
            if found_canon:
                return sorted(found_canon, key=control_sort_key), f"alias:{canon}"
        for _depth, ancestor in graph.ancestors_by_depth(cid, max_depth):
            found_anc, _ = direct_with_prov(fw_key, ancestor)
            if found_anc:
                return sorted(found_anc, key=control_sort_key), f"inherited:{ancestor}"
        members = graph.members_of(cid)
        if members:
            member_hits: set[str] = set()
            for member in members:
                m_direct, _ = direct_with_prov(fw_key, member)
                member_hits.update(m_direct)
            if not member_hits:
                for member in members:
                    for _d, ancestor in graph.ancestors_by_depth(member, max_depth):
                        m_anc, _ = direct_with_prov(fw_key, ancestor)
                        if m_anc:
                            member_hits.update(m_anc)
                            break
            if member_hits:
                return sorted(member_hits, key=control_sort_key), "grouping_members"
        return [], None

    universe: set[str] = set(asvs_direct)
    universe.update(opencre.cwe_to_asvs)
    universe.update(opencre.cwe_to_iso27001)
    universe.update(chk["cwe_id"] for chk in all_curated)
    universe.update(r.cwe_id for r in zap_rules)
    universe.update(graph.aliases.keys())
    universe.update(graph.aliases.values())
    for fw in frameworks_cfg.values():
        for rule in fw["rules"]:
            universe.update(rule.get("cwe_ids", []))
            universe.update(rule.get("cwe_roots", []))

    fw_keys = ["asvs", "pci_dss", "iso27001"]
    cwe_mappings: dict[str, Any] = {}
    referenced_asvs: set[str] = set()
    coverage = Counter()
    for cid in sorted(universe, key=cwe_sort_key):
        entry: dict[str, Any] = {}
        provenance: dict[str, str] = {}
        for fw_key in fw_keys:
            controls, prov = resolve(fw_key, cid)
            if controls:
                entry[fw_key] = controls
                provenance[fw_key] = prov or ""
                coverage[fw_key] += 1
                if fw_key == "asvs":
                    referenced_asvs.update(controls)
        if entry:
            entry["provenance"] = provenance
            cwe_mappings[cid] = entry
        elif cid in {c["cwe_id"] for c in all_curated}:
            report.errors.append(
                f"Curated check CWE {cid} has no compliance mapping in any framework"
            )

    # Dual-key WSTG mappings from OWASP OpenCRE.
    wstg_mappings: dict[str, Any] = {}
    all_wstg_keys = sorted(set(opencre.wstg_to_asvs) | set(opencre.wstg_to_iso27001))
    for wid in all_wstg_keys:
        w_entry: dict[str, Any] = {}
        w_prov: dict[str, str] = {}
        w_asvs = sorted(opencre.wstg_to_asvs.get(wid, set()), key=control_sort_key)
        if w_asvs:
            w_entry["asvs"] = w_asvs
            w_prov["asvs"] = "opencre"
            referenced_asvs.update(w_asvs)
        w_iso = sorted(opencre.wstg_to_iso27001.get(wid, set()), key=control_sort_key)
        if w_iso:
            w_entry["iso27001"] = w_iso
            w_prov["iso27001"] = "opencre"
        if w_entry:
            w_entry["provenance"] = w_prov
            wstg_mappings[wid] = w_entry

    # Every curated check must map to all three frameworks (CWE, WSTG, or extra_controls).
    for chk in all_curated:
        mapped = cwe_mappings.get(chk["cwe_id"], {})
        w_mapped = wstg_mappings.get(chk["wstg_id"], {})
        for fw_key in fw_keys:
            if (
                fw_key not in mapped
                and fw_key not in w_mapped
                and not chk.get("extra_controls", {}).get(fw_key)
            ):
                report.errors.append(f"{chk['check_id']} ({chk['cwe_id']}) has no {fw_key} mapping")

    zap_cwes = {r.cwe_id for r in zap_rules}
    report.stats["mapped_cwes"] = len(cwe_mappings)
    report.stats["wstg_mappings"] = len(wstg_mappings)
    report.stats["opencre_cres"] = opencre.cre_count
    report.stats["coverage"] = dict(coverage)
    report.stats["zap_cwe_coverage"] = {
        fw: f"{sum(1 for c in zap_cwes if fw in cwe_mappings.get(c, {}))}/{len(zap_cwes)}"
        for fw in fw_keys
    }

    for chk in all_curated:
        for ctrl in chk.get("extra_controls", {}).get("asvs", []):
            if ctrl in asvs_by_id:
                referenced_asvs.add(ctrl)

    asvs_controls = {
        rid: {
            "chapter": asvs_by_id[rid].chapter,
            "min_level": asvs_by_id[rid].min_level,
            "description": asvs_by_id[rid].description,
        }
        for rid in sorted(referenced_asvs, key=control_sort_key)
    }
    check_overrides = {
        chk["check_id"]: chk["extra_controls"] for chk in all_curated if chk.get("extra_controls")
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/build_databases.py",
        "sources": sources,
        "scoring": compliance["scoring"],
        "frameworks": {
            "asvs": {
                "name": "OWASP ASVS",
                "version": "4.0.3",
                "levels": [1, 2, 3],
                "controls": asvs_controls,
            },
            "pci_dss": {
                "name": frameworks_cfg["pci_dss"]["name"],
                "version": frameworks_cfg["pci_dss"]["version"],
                "controls": frameworks_cfg["pci_dss"]["controls"],
            },
            "iso27001": {
                "name": frameworks_cfg["iso27001"]["name"],
                "version": frameworks_cfg["iso27001"]["version"],
                "controls": frameworks_cfg["iso27001"]["controls"],
            },
        },
        "check_overrides": check_overrides,
        "wstg_mappings": wstg_mappings,
        "cwe_mappings": cwe_mappings,
    }


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def build(fetcher: SourceFetcher) -> tuple[dict[str, Any], dict[str, Any], BuildReport]:
    report = BuildReport()
    native = load_json(CURATION_DIR / "native_checks.json")["checks"]
    active = load_json(CURATION_DIR / "active_checks.json")["checks"]
    nmap = load_json(CURATION_DIR / "nmap_checks.json")["checks"]
    severity_rules = load_json(CURATION_DIR / "severity_rules.json")
    compliance = load_json(CURATION_DIR / "compliance_rules.json")

    wstg = parse_wstg(fetcher.wstg_checklist())
    asvs = parse_asvs(fetcher.asvs_flat())
    entries, cwe_meta, views_meta = parse_cwe(fetcher.cwe_zip())
    zap_rules, zap_commit, zap_skipped = parse_zap(
        fetcher.zap_alerts(), severity_rules["zap_risk_map"]
    )
    opencre = parse_opencre(
        fetcher.opencre_all_cres(),
        asvs_ids={r.req_id for r in asvs},
        valid_wstg=wstg,
        valid_iso=set(compliance["frameworks"]["iso27001"]["controls"]),
    )
    graph = CweGraph(entries, aliases=compliance.get("cwe_aliases"))
    report.stats["zap_alerts_without_cwe"] = len(zap_skipped)

    lock = fetcher.lock
    sources = {
        "wstg": {
            "version": "4.2",
            "commit": lock.get("wstg_v4.2_checklist.json", {}).get("commit", ""),
        },
        "asvs": {
            "version": "4.0.3",
            "commit": lock.get("asvs_4.0.3_flat.json", {}).get("commit", ""),
        },
        "mitre_cwe": {"version": cwe_meta["version"], "date": cwe_meta["date"]},
        "owasp_zap_alerts": {"commit": zap_commit},
        "opencre": {
            "cres": opencre.cre_count,
            "wstg_mapped": len(set(opencre.wstg_to_asvs) | set(opencre.wstg_to_iso27001)),
        },
        "curation": {
            name: sha256((CURATION_DIR / name).read_bytes())[:16]
            for name in (
                "native_checks.json",
                "active_checks.json",
                "nmap_checks.json",
                "severity_rules.json",
                "compliance_rules.json",
            )
        },
    }

    validate_curated_checks(native, active, nmap, wstg, graph, zap_rules, report)
    tech_db = build_technical_db(
        native,
        active,
        nmap,
        severity_rules,
        compliance,
        asvs,
        wstg,
        graph,
        zap_rules,
        opencre,
        views_meta,
        sources,
        report,
    )
    mappings = build_mappings(
        native,
        active,
        nmap,
        compliance,
        asvs,
        graph,
        zap_rules,
        opencre,
        sources,
        report,
    )
    return tech_db, mappings, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--refresh", action="store_true", help="Re-download all upstream sources.")
    mode.add_argument("--offline", action="store_true", help="Use cached sources only.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if generated outputs differ from committed files.",
    )
    args = parser.parse_args(argv)

    fetcher = SourceFetcher(refresh=args.refresh, offline=args.offline)
    try:
        tech_db, mappings, report = build(fetcher)
    except BuildError as exc:
        print(f"[!] Build failed: {exc}", file=sys.stderr)
        return 1

    for warning in sorted(set(report.warnings)):
        print(f"[warn] {warning}")
    if report.errors:
        for error in report.errors:
            print(f"[error] {error}", file=sys.stderr)
        print(f"[!] Build failed with {len(report.errors)} validation error(s).", file=sys.stderr)
        return 1

    outputs = {TECH_DB_OUT: dump_json(tech_db), MAPPINGS_OUT: dump_json(mappings)}
    if args.check:
        stale = [
            p
            for p, text in outputs.items()
            if not p.exists() or p.read_text(encoding="utf-8") != text
        ]
        for path in stale:
            print(f"[error] {path.relative_to(ROOT)} is out of date", file=sys.stderr)
        return 1 if stale else 0

    fetcher.save_lock()
    for path, text in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"[*] Wrote {path.relative_to(ROOT)} ({len(text.encode('utf-8')) // 1024} KB)")
    print("[*] Stats: " + json.dumps(report.stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
