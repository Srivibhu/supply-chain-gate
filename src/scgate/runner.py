"""Run every enabled scanner over one checkout."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import guide
from .config import Config
from .deps import ecosystems
from .deps import scan as deps_scan
from .deps.advisories import OsvApi, open_local
from .deps.symbols import SymbolSource
from .models import Finding, number_occurrences
from .scan import authz, flow, tools


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def scan(root: Path, cfg: Config, cache: Path, advisory_db: list[Path] | None = None,
         say: Callable[[str], None] = lambda name: None) -> ScanResult:
    res = ScanResult()
    curated = Path(__file__).parent / "deps" / "symbols.yaml"

    def deps():
        db = open_local(advisory_db) if advisory_db else OsvApi()
        found, res.stats["deps"] = deps_scan.scan(root, db, SymbolSource(curated, cache / "symbols"),
                                                  cache / "wheels", cfg.excluded)
        more, res.stats["other_deps"] = ecosystems.scan(root, db.records)
        return found + more

    jobs = {"semgrep": lambda: tools.semgrep(root), "bandit": lambda: tools.bandit(root),
            "flow": lambda: flow.scan(root, cfg.excluded),
            "authz": lambda: authz.scan(root, cfg.excluded), "secrets": lambda: tools.secrets(root),
            "iac": lambda: tools.iac(root), "deps": deps}
    for name in cfg.scanners:
        say(name)
        try:
            got = jobs[name]()
        except Exception as e:  # noqa: BLE001 - any scanner failure must surface as a failed gate
            res.errors.append(f"{name}: {type(e).__name__}: {e}"[:500])
            continue
        # secrets are never excluded: a key in tests/ is still a leaked key
        res.findings += [f for f in got if name in ("secrets", "deps") or not cfg.excluded(f.path)]
    ours = {(f.path, f.line) for f in res.findings if f.scanner in ("flow", "semgrep")}      # say each problem once
    res.findings = [f for f in res.findings if f.scanner != "bandit" or (f.path, f.line) not in ours]
    flows: dict[tuple, int] = {}
    for f in res.findings:
        if f.scanner == "flow":
            k = (f.path, f.line, guide.cwe(f))
            flows[k] = max(flows.get(k, 0), f.severity)
    # a rule that matches the same call adds nothing, unless it rates the problem higher
    res.findings = [f for f in res.findings
                    if f.scanner != "semgrep" or flows.get((f.path, f.line, guide.cwe(f)), -1) < f.severity]
    done = [s for s in cfg.scanners if not any(e.startswith(f"{s}: ") for e in res.errors)]
    res.stats["scanners"] = {s: sum(f.scanner == s and f.severity > 0 for f in res.findings) for s in done}
    number_occurrences(res.findings)
    return res
