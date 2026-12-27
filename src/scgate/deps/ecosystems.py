"""Known problems in npm, Go and Rust packages. Versions are compared as semver.

There is no call graph for these languages, so every hit is marked "unknown", never "not reachable".
"""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from ..models import Finding, Reach, Severity
from .advisories import cvss3_severity

SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def semver(text: str) -> tuple | None:
    m = SEMVER.match(str(text).strip())
    if not m:
        return None
    # numeric parts sort before text ones, and any pre-release sorts before the release itself
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m[4].split(".")) if m[4] else ()
    return (int(m[1]), int(m[2] or 0), int(m[3] or 0), 0 if pre else 1, pre)


def affected(version: str, ranges: list[dict]) -> bool:
    v = semver(version)
    if v is None:
        return False
    for r in ranges:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        inside = False
        events = [(semver(val), kind) for e in r.get("events", []) for kind, val in e.items() if semver(val)]
        for at, kind in sorted(events, key=lambda e: (e[0], e[1] != "introduced")):
            if kind == "introduced" and v >= at:
                inside = True
            elif (kind == "fixed" and v >= at) or (kind == "last_affected" and v > at):
                inside = False
        if inside:
            return True
    return False


def _line(text: str, needle: str) -> int:
    at = text.find(needle)
    return text.count("\n", 0, at) + 1 if at >= 0 else 1


def _npm(text: str):
    data = json.loads(text)
    for key, p in (data.get("packages") or {}).items():
        if "node_modules/" in key and "version" in p and not p.get("link"):
            yield p.get("name") or key.rsplit("node_modules/", 1)[1], p["version"], bool(p.get("dev")), f'"{key}"'
    if "packages" not in data:
        stack = list((data.get("dependencies") or {}).items())
        while stack:
            name, p = stack.pop()
            if "version" in p:
                yield name, p["version"], bool(p.get("dev")), f'"{name}"'
            stack += (p.get("dependencies") or {}).items()


def _pnpm(text: str):
    for m in re.finditer(r"^  '?/?((?:@[\w.-]+/)?[\w.-]+)@(\d[^:'(\s]*)[^:\n]*'?:", text, re.M):
        yield m[1], m[2], False, m[0]


def _yarn(text: str):
    for m in re.finditer(r'^"?((?:@[\w.-]+/)?[\w.-]+)@[^\n]*:\n\s+version:? "?(\d[^"\n]*)"?', text, re.M):
        yield m[1], m[2], False, m[0]


def _go(text: str):
    for m in re.finditer(r"^(?:require\s+|\t)([\w.~-]+\.[\w.~/-]+) (v\d\S*)", text, re.M):
        yield m[1], m[2], False, m[0]


def _cargo(text: str):
    for p in tomllib.loads(text).get("package", []):
        if "source" in p:
            yield p["name"], p["version"], False, f'name = "{p["name"]}"\nversion = "{p["version"]}"'


READERS = {"package-lock.json": ("npm", _npm), "npm-shrinkwrap.json": ("npm", _npm), "pnpm-lock.yaml": ("npm", _pnpm),
           "yarn.lock": ("npm", _yarn), "go.mod": ("Go", _go), "Cargo.lock": ("crates.io", _cargo)}


def scan(root: Path, records) -> tuple[list[Finding], dict]:
    """records(ecosystem, name) returns OSV records."""
    found, stats, seen = [], {"packages": 0, "files": [], "unreadable": []}, set()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.name not in READERS or p.is_symlink() or not p.is_file() or "node_modules/" in rel or "/." in f"/{rel}":
            continue
        eco, read = READERS[p.name]
        text = p.read_text(errors="replace")
        try:
            packages = list(read(text))
        except (ValueError, AttributeError, TypeError):
            stats["unreadable"].append(rel)
            continue
        stats["files"].append(rel)
        for name, version, dev, needle in packages:
            if (eco, name, version) in seen:
                continue
            seen.add((eco, name, version))
            stats["packages"] += 1
            for d in records(eco, name):
                mine = [a for a in d.get("affected", []) if a.get("package") == {"ecosystem": eco, "name": name}]
                if d.get("withdrawn") or not any(affected(version, a.get("ranges") or []) for a in mine):
                    continue
                label = (d.get("database_specific") or {}).get("severity")
                sev = max((s for s in (cvss3_severity(str(x.get("score", ""))) for x in d.get("severity") or []) if s),
                          default=None) or (Severity.parse(label) if label else Severity.HIGH)
                fixed = sorted({str(e["fixed"]) for a in mine for r in a.get("ranges") or [] for e in r["events"]
                                if "fixed" in e})
                found.append(Finding("deps", d["id"], sev, f"{name} {version}: {(d.get('summary') or '')[:200]}", rel,
                                     _line(text, needle), f"{name}=={version}", Reach.UNKNOWN, [],
                                     {"aliases": d.get("aliases") or [], "fixed": fixed, "package": name,
                                      "version": version, "ecosystem": eco, "dev": dev,
                                      "reason": f"paths are not traced for {eco} packages"}))
    return found, stats
