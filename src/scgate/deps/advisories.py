"""Match pins against OSV-format advisories, from a clone of pypa/advisory-database or the OSV API."""
from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ..models import Severity

try:
    _Loader = yaml.CSafeLoader
except AttributeError:
    _Loader = yaml.SafeLoader


@dataclass
class Advisory:
    id: str
    package: str
    summary: str
    aliases: list[str] = field(default_factory=list)
    severity: Severity | None = None
    fixed: list[str] = field(default_factory=list)
    fix_commits: list[tuple[str, str]] = field(default_factory=list)  # (repo url, sha)
    withdrawn: bool = False
    _affected: list[dict] = field(default_factory=list)

    def affects(self, version: str) -> bool:
        if self.withdrawn:
            return False
        try:
            v = Version(version)
        except InvalidVersion:
            return False
        for a in self._affected:
            if version in {str(x) for x in a.get("versions") or []}:
                return True
            for r in a.get("ranges") or []:
                if r.get("type") == "ECOSYSTEM" and _in_range(v, r.get("events", [])):
                    return True
        return False


def _in_range(v: Version, events: list[dict]) -> bool:
    """OSV evaluation: walk events in version order, tracking whether v is inside an open interval."""
    def key(e):
        kind, val = next(iter(e.items()))
        return (Version("0") if str(val) == "0" else Version(str(val)), kind != "introduced")
    inside = False
    try:
        for e in sorted(events, key=key):
            kind, val = next(iter(e.items()))
            at = Version("0.dev0") if str(val) == "0" else Version(str(val))
            if kind == "introduced" and v >= at:
                inside = True
            elif (kind == "fixed" and v >= at) or (kind == "last_affected" and v > at):
                inside = False
    except InvalidVersion:
        return False
    return inside


def cvss3_severity(vector: str) -> Severity | None:
    """Base score of a CVSS 3.x vector, turned into its rating."""
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":") for p in vector.split("/")[1:])
    try:
        changed = m["S"] == "C"
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        pr = ({"N": .85, "L": .68, "H": .5} if changed else {"N": .85, "L": .62, "H": .27})[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in "CIA")
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return Severity.INFO
    raw = min((1.08 if changed else 1) * (impact + 8.22 * av * ac * pr * ui), 10)
    score = -(-round(raw * 100000) // 10000) / 10            # round up to one decimal
    return (Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7
            else Severity.MEDIUM if score >= 4 else Severity.LOW)


def from_osv(d: dict, package: str) -> Advisory:
    mine = [a for a in d.get("affected", []) if a.get("package", {}).get("ecosystem") == "PyPI"
            and canonicalize_name(a["package"]["name"]) == package]
    commits, fixed = [], []
    for a in mine:
        for r in a.get("ranges") or []:
            for e in r.get("events", []):
                if "fixed" in e:
                    if r.get("type") == "GIT":
                        commits.append((r.get("repo", ""), str(e["fixed"])))
                    else:
                        fixed.append(str(e["fixed"]))
    for ref in d.get("references") or []:
        parts = ref.get("url", "").split("#")[0].rstrip("/").split("/")
        if len(parts) == 7 and parts[2] == "github.com" and parts[5] == "commit":
            commits.append(("/".join(parts[:5]), parts[6].removesuffix(".patch").removesuffix(".diff")))
    unique = list(dict.fromkeys((r.removesuffix(".git").rstrip("/").lower(), s.lower()) for r, s in commits
                                if r.startswith("https://github.com/")))
    sev = None
    for s in d.get("severity") or []:
        sev = max(filter(None, [sev, cvss3_severity(str(s.get("score", "")))]), default=None)
    if sev is None and (label := (d.get("database_specific") or {}).get("severity")):
        sev = Severity.parse(label)
    text = d.get("summary") or (d.get("details") or "").strip().split("\n")[0]
    return Advisory(d["id"], package, text[:200], d.get("aliases") or [], sev, sorted(set(fixed)), unique,
                    bool(d.get("withdrawn")), mine)


class LocalDB:
    """A checkout of github.com/pypa/advisory-database (CC-BY 4.0)."""

    def __init__(self, root: Path):
        self.root = root / "vulns" if (root / "vulns").is_dir() else root
        if not self.root.is_dir():
            raise FileNotFoundError(f"advisory database not found at {root}")

    def lookup(self, name: str) -> list[Advisory]:
        return [from_osv(yaml.load(p.read_text(), Loader=_Loader), name)  # noqa: S506 (a safe loader)
                for p in sorted((self.root / name).glob("*.yaml"))]


class GhsaDB:
    """A checkout of github.com/github/advisory-database (CC-BY 4.0), indexed by package on first use."""

    def __init__(self, root: Path):
        self.root = root / "advisories" / "github-reviewed"
        if not self.root.is_dir():
            raise FileNotFoundError(f"GitHub advisory database not found at {root}")
        self._index: dict[tuple[str, str], list[dict]] | None = None

    def lookup(self, name: str) -> list[Advisory]:
        return [from_osv(d, name) for d in self.records("PyPI", name)]

    def records(self, ecosystem: str, name: str) -> list[dict]:
        if self._index is None:
            self._index = {}
            for p in sorted(self.root.rglob("*.json")):
                raw = p.read_bytes()
                if not any(e in raw for e in (b'"PyPI"', b'"npm"', b'"Go"', b'"crates.io"')):
                    continue
                d = json.loads(raw)
                d.pop("details", None)                         # long text, never shown
                keys = {(a["package"]["ecosystem"], a["package"]["name"]) for a in d.get("affected", []) if a.get("package")}
                for eco, pkg in keys:
                    if eco in ("PyPI", "npm", "Go", "crates.io"):
                        self._index.setdefault((eco, canonicalize_name(pkg) if eco == "PyPI" else pkg), []).append(d)
        return self._index.get((ecosystem, name), [])


class Combined:
    """Several sources. They disagree on ranges, so a pin is affected if any of them says so."""

    def __init__(self, *dbs):
        self.dbs = dbs

    def lookup(self, name: str) -> list[Advisory]:
        return [a for db in self.dbs for a in db.lookup(name)]

    def records(self, ecosystem: str, name: str) -> list[dict]:
        return [r for db in self.dbs if hasattr(db, "records") for r in db.records(ecosystem, name)]


def open_local(paths: list[Path]) -> Combined:
    return Combined(*[GhsaDB(p) if (p / "advisories").is_dir() else LocalDB(p) for p in paths])


class OsvApi:
    URL = "https://api.osv.dev/v1/query"

    def __init__(self, opener=urllib.request.urlopen):
        self.open = opener

    def lookup(self, name: str) -> list[Advisory]:
        return [from_osv(v, name) for v in self.records("PyPI", name)]

    def records(self, ecosystem: str, name: str) -> list[dict]:
        out, token = [], None
        while True:
            body = {"package": {"name": name, "ecosystem": ecosystem}, **({"page_token": token} if token else {})}
            req = urllib.request.Request(self.URL, json.dumps(body).encode(),  # noqa: S310
                                         {"Content-Type": "application/json"})
            with self.open(req, timeout=20) as r:
                data = json.loads(r.read())
            out += data.get("vulns", [])
            token = data.get("next_page_token")
            if not token:
                return out


def match(db, name: str, version: str) -> list[Advisory]:
    """Advisories that hit this pin, with records for the same flaw merged through their aliases."""
    merged: list[Advisory] = []
    for adv in db.lookup(name):
        if not adv.affects(version):
            continue
        ids = {adv.id, *adv.aliases}
        twin = next((m for m in merged if ids & {m.id, *m.aliases}), None)
        if twin is None:
            merged.append(adv)
            continue
        twin.aliases = sorted({*twin.aliases, *ids} - {twin.id})
        twin.fix_commits = list(dict.fromkeys([*twin.fix_commits, *adv.fix_commits]))
        twin.severity = max(filter(None, [twin.severity, adv.severity]), default=None)
        twin.fixed = sorted({*twin.fixed, *adv.fixed})
    return merged
