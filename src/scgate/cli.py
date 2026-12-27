"""scgate scan | gate | threat | history. Exit codes: 0 passed, 1 blocked, 2 usage or config error."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import __version__, report
from .config import ConfigError, load
from .gate import decide
from .models import Finding
from .runner import scan
from .scan import history, tools
from .threat import stride


def _write(path: str | None, text: str) -> None:
    if path == "-" or path is None:
        print(text)
    else:
        Path(path).write_text(text)


def _load(path: str) -> dict:
    data = json.loads(Path(path).read_text())
    data["findings"] = [Finding.from_dict(x) for x in data["findings"]]
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scgate")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="run the scanners and write findings as JSON")
    s.add_argument("root", type=Path)
    s.add_argument("--config", type=Path)
    s.add_argument("--advisory-db", type=Path, action="append",
                   help="clone of pypa/advisory-database or github/advisory-database; repeatable. Default: the OSV API")
    s.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "scgate")
    s.add_argument("-o", "--output")
    g = sub.add_parser("gate", help="compare head with base and decide")
    g.add_argument("head")
    g.add_argument("--base")
    g.add_argument("--zap", type=Path, help="ZAP JSON report to include")
    g.add_argument("--config", type=Path)
    g.add_argument("--markdown")
    g.add_argument("--sarif")
    g.add_argument("--html", help="write a standalone HTML report")
    g.add_argument("--repo", default="", help="repo name shown on the HTML report")
    t = sub.add_parser("threat", help="STRIDE checklist for a unified diff")
    t.add_argument("diff", type=Path)
    h = sub.add_parser("history", help="look for credentials in every commit, including deleted ones")
    h.add_argument("root", type=Path)
    a = p.parse_args(argv)
    try:
        if a.cmd == "threat":
            print(stride.checklist(stride.detect(a.diff.read_text(errors="replace"))))
            return 0
        if a.cmd == "history":
            leaks = history.scan(a.root)
            for x in leaks:
                state = "still in the code" if x.still_present else "deleted, but still in history"
                print(f"{x.kind} {x.name} {x.path} first in {x.commit} (id {x.digest}): {state}")
            print(f"{len(leaks)} credential(s) in history." + (" Revoke each one." if leaks else ""))
            return 1 if leaks else 0
        cfg = load(a.config)
        if a.cmd == "scan":
            if not a.root.is_dir():
                raise ConfigError(f"not a folder: {a.root}")
            r = scan(a.root.resolve(), cfg, a.cache, a.advisory_db)
            _write(a.output, json.dumps({"findings": [f.to_dict() for f in r.findings], "errors": r.errors,
                                         "stats": r.stats}, indent=1))
            return 2 if r.errors else 0
        head = _load(a.head)
        base = _load(a.base) if a.base else None
        findings = head["findings"] + (tools.zap(a.zap) if a.zap else [])
        errors = head["errors"] + [f"base: {e}" for e in (base or {}).get("errors", [])]
        d = decide(findings, base["findings"] if base else None, cfg, errors=errors)
        _write(a.markdown, report.markdown(d))
        if a.sarif:
            Path(a.sarif).write_text(json.dumps(report.sarif(d.blocking + d.advisory + d.existing), indent=1))
        if a.html:
            _write(a.html, report.html(d, a.repo))
        return 0 if d.passed else 1
    except (ConfigError, OSError, KeyError, ValueError, subprocess.SubprocessError, tools.ScanError) as e:
        print(f"scgate: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
