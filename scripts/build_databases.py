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

CWE_RESEARCH_VIEW = "1000"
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


def parse_cwe(zip_bytes: bytes) -> tuple[dict[str, CweEntry], dict[str, str]]:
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
        primary: list[str] = []
        secondary: list[str] = []
        for rel in weakness.iterfind(f"{prefix}Related_Weaknesses/{prefix}Related_Weakness", ns):
            if (
                rel.attrib.get("Nature") != "ChildOf"
                or rel.attrib.get("View_ID") != CWE_RESEARCH_VIEW
            ):
                continue
            target = f"CWE-{rel.attrib['CWE_ID']}"
            (primary if rel.attrib.get("Ordinal") == "Primary" else secondary).append(target)
        parents = list(dict.fromkeys(primary + secondary))
        entries[cid] = CweEntry(
            cwe_id=cid,
            name=weakness.attrib.get("Name", ""),
            kind="weakness",
            status=weakness.attrib.get("Status", ""),
            abstraction=weakness.attrib.get("Abstraction"),
            parents=parents,
        )
    for cat_xpath in (
        f".//{prefix}Categories/{prefix}Category",
        f".//{prefix}Groupings/{prefix}Grouping",
    ):
        for category in root.iterfind(cat_xpath, ns):
            cid = f"CWE-{category.attrib['ID']}"
            entries[cid] = CweEntry(
                cwe_id=cid,
                name=category.attrib.get("Name", ""),
                kind="category",
                status=category.attrib.get("Status", ""),
                abstraction=None,
            )
    if len(entries) < 500:
        raise BuildError(f"CWE catalog unexpectedly small ({len(entries)} entries)")
    return entries, meta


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
    def __init__(self, entries: dict[str, CweEntry]) -> None:
        self.entries = entries
        self._ancestor_cache: dict[str, set[str]] = {}

    def __contains__(self, cwe_id: str) -> bool:
        return cwe_id in self.entries

    def ancestors(self, cwe_id: str) -> set[str]:
        """All ancestors via ChildOf (any ordinal), excluding the node itself."""
        if cwe_id in self._ancestor_cache:
            return self._ancestor_cache[cwe_id]
        seen: set[str] = set()
        stack = list(self.entries[cwe_id].parents) if cwe_id in self.entries else []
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
        out: list[tuple[int, str]] = []
        seen = {cwe_id}
        queue: deque[tuple[int, str]] = deque(
            (1, p) for p in self.entries.get(cwe_id, CweEntry("", "", "", "", None)).parents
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
        return cwe_id in roots or bool(self.ancestors(cwe_id) & roots)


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

    # Scope cwe_catalog to web/scanner/ASVS/compliance-reachable CWEs + full ancestor chains.
    seed_cwes: set[str] = set()
    seed_cwes.update(chk["cwe_id"] for chk in [*native, *active, *nmap])
    seed_cwes.update(r.cwe_id for r in zap_rules if r.cwe_id in graph)
    seed_cwes.update(cid for req in asvs for cid in req.cwe_ids if cid in graph)
    seed_cwes.update(c for c in promo["cwe_roots"] if c in graph)
    for fw in compliance["frameworks"].values():
        for rule in fw["rules"]:
            seed_cwes.update(
                c for c in rule.get("cwe_ids", []) + rule.get("cwe_roots", []) if c in graph
            )
    included_cwes: set[str] = set(seed_cwes)
    for cid in seed_cwes:
        included_cwes.update(a for a in graph.ancestors(cid) if a in graph)

    cwe_catalog: dict[str, Any] = {}
    for cid in sorted(included_cwes, key=cwe_sort_key):
        entry = graph.entries[cid]
        item: dict[str, Any] = {"name": entry.name, "type": entry.kind, "status": entry.status}
        if entry.abstraction:
            item["abstraction"] = entry.abstraction
        if entry.parents:
            item["parents"] = entry.parents
        votes = wstg_votes.get(cid)
        if votes:
            item["wstg_ids"] = [w for w, _ in sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))]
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
    sources: dict[str, Any],
    report: BuildReport,
) -> dict[str, Any]:
    all_curated = [*native, *active, *nmap]
    max_depth = int(compliance["scoring"]["inheritance_max_depth"])
    frameworks_cfg = compliance["frameworks"]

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

    def direct(fw_key: str, cid: str) -> set[str]:
        if fw_key == "asvs":
            return set(asvs_direct.get(cid, set()))
        return curated_direct(fw_key, cid)

    def resolve(fw_key: str, cid: str) -> tuple[list[str], str | None]:
        found = direct(fw_key, cid)
        if found:
            return sorted(found, key=control_sort_key), "direct"
        for _depth, ancestor in graph.ancestors_by_depth(cid, max_depth):
            found = direct(fw_key, ancestor)
            if found:
                return sorted(found, key=control_sort_key), f"inherited:{ancestor}"
        return [], None

    universe: set[str] = set(asvs_direct)
    universe.update(chk["cwe_id"] for chk in all_curated)
    universe.update(r.cwe_id for r in zap_rules)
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

    # Every curated check (native + active) must map to all three frameworks.
    for chk in all_curated:
        mapped = cwe_mappings.get(chk["cwe_id"], {})
        for fw_key in fw_keys:
            if fw_key not in mapped and not chk.get("extra_controls", {}).get(fw_key):
                report.errors.append(f"{chk['check_id']} ({chk['cwe_id']}) has no {fw_key} mapping")

    zap_cwes = {r.cwe_id for r in zap_rules}
    report.stats["mapped_cwes"] = len(cwe_mappings)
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
    entries, cwe_meta = parse_cwe(fetcher.cwe_zip())
    zap_rules, zap_commit, zap_skipped = parse_zap(
        fetcher.zap_alerts(), severity_rules["zap_risk_map"]
    )
    graph = CweGraph(entries)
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
        sources,
        report,
    )
    mappings = build_mappings(
        native, active, nmap, compliance, asvs, graph, zap_rules, sources, report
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
