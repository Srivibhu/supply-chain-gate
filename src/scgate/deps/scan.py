"""Dependency scanner: pins -> advisories -> affected functions -> reachability -> Findings."""
from __future__ import annotations

import tempfile
from collections.abc import Callable
from pathlib import Path

from ..models import Finding, Severity
from ..reach.callgraph import SourceIndex
from ..reach.engine import Engine
from . import advisories, fetch, manifest
from .symbols import SymbolSource


def scan(root: Path, db, symbols: SymbolSource, wheel_cache: Path, exclude: Callable[[str], bool],
         fetcher=fetch.fetch) -> tuple[list[Finding], dict]:
    deps, unpinned = manifest.discover(root)
    hits = [(d, a) for d in deps for a in advisories.match(db, d.name, d.version)]
    stats = {"pins": len(deps), "unpinned": unpinned, "advisories": len(hits), "no_source": []}
    if not hits:
        return [], stats
    with tempfile.TemporaryDirectory() as tmp:
        site = Path(tmp)
        stats["no_source"] = fetcher(deps, wheel_cache, site)
        engine = Engine(SourceIndex(root, site, exclude))
        stats["graph_nodes"] = len(engine.graph.nodes)
        out = []
        for d, a in hits:
            table, source = symbols.lookup(a)
            v = engine.judge(table, source, symbols.barriers(a))
            out.append(Finding(
                "deps", a.id, a.severity or Severity.HIGH,       # unrated advisories are treated as high
                f"{d.name} {d.version}: {a.summary}", d.path, d.line, f"{d.name}=={d.version}", v.reach, v.trace,
                {"aliases": a.aliases, "fixed": a.fixed, "reason": v.reason, "symbols": v.symbols[:12],
                 "package": d.name, "version": d.version, "severity_known": a.severity is not None}))
    return out, stats
