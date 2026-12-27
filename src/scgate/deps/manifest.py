"""Read pinned dependencies. Only exact pins are analysed; anything else is returned as unpinned."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

_REQ_FILE = re.compile(r"^(requirements([-_.].*)?|reqs?)\.txt$|^requirements/.+\.txt$")


@dataclass(frozen=True)
class Dep:
    name: str
    version: str
    path: str
    line: int


def parse_requirements(root: Path, rel: str, seen: set[str] | None = None) -> tuple[list[Dep], list[str]]:
    seen = seen if seen is not None else set()
    file = (root / rel).resolve()
    if rel in seen or not file.is_file() or not file.is_relative_to(root.resolve()):
        return [], []
    seen.add(rel)
    deps, unpinned = [], []
    logical, start = "", 0
    for i, raw in enumerate(file.read_text(errors="replace").splitlines(), 1):
        if not logical:
            start = i
        text = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if text.endswith("\\"):
            logical += text[:-1] + " "
            continue
        line, logical = (logical + text).strip(), ""
        if not line:
            continue
        if m := re.match(r"^(?:-r|--requirement|-c|--constraint)[ =]+(\S+)$", line):
            sub = (Path(rel).parent / m[1]).as_posix()
            d, u = parse_requirements(root, sub, seen)
            deps, unpinned = deps + d, unpinned + u
            continue
        if line.startswith("-"):
            continue
        line = re.split(r"\s--hash[ =]", line)[0].strip()
        try:
            req = Requirement(line)
        except InvalidRequirement:
            unpinned.append(line)
            continue
        if req.marker and not req.marker.evaluate():
            continue
        pins = [s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
        if len(pins) == 1:
            deps.append(Dep(canonicalize_name(req.name), pins[0], rel, start))
        else:
            unpinned.append(req.name)
    return deps, unpinned


def parse_lock(root: Path, rel: str) -> tuple[list[Dep], list[str]]:
    """uv.lock and poetry.lock share the [[package]] layout."""
    text = (root / rel).read_text(errors="replace")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return [], [rel]
    lines = text.splitlines()
    out = []
    for p in data.get("package", []):
        src = p.get("source", {})
        if any(k in src for k in ("editable", "virtual", "directory", "path")) or "version" not in p:
            continue
        line = next((i for i, x in enumerate(lines, 1) if x == f'name = "{p["name"]}"'), 1)
        out.append(Dep(canonicalize_name(p["name"]), p["version"], rel, line))
    return out, []


def discover(root: Path) -> tuple[list[Dep], list[str]]:
    deps: dict[tuple, Dep] = {}
    unpinned: list[str] = []
    seen: set[str] = set()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink() or not p.is_file() or "/." in f"/{rel}" or "node_modules" in rel:
            continue
        if p.name in ("uv.lock", "poetry.lock"):
            d, u = parse_lock(root, rel)
        elif _REQ_FILE.match(p.name) or _REQ_FILE.match("/".join(rel.split("/")[-2:])):
            d, u = parse_requirements(root, rel, seen)
        else:
            continue
        unpinned += u
        for x in d:
            deps.setdefault((x.name, x.version), x)
    return list(deps.values()), sorted(set(unpinned))
