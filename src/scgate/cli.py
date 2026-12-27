"""scgate report | serve | scan | gate | threat | history. Exit codes: 0 passed, 1 blocked, 2 usage or config error."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__, remote, report
from .config import ConfigError, load
from .gate import decide
from .models import Finding
from .runner import scan
from .scan import history, tools
from .threat import stride
from .web import page, serve


def _write(path: str | None, text: str) -> None:
    if path == "-" or path is None:
        print(text)
    else:
        Path(path).write_text(text)


def _load(path: str) -> dict:
    data = json.loads(Path(path).read_text())
    data["findings"] = [Finding.from_dict(x) for x in data["findings"]]
    return data


def _report(a: argparse.Namespace) -> int:
    folder = Path(a.target)
    with tempfile.TemporaryDirectory() as tmp:
        if folder.is_dir():
            root, name = folder.resolve(), remote.origin(folder)
            commit = remote.commit(root)
        else:
            root, name = Path(tmp) / "repo", remote.parse(a.target)
            commit = remote.clone(name, root)
        # a downloaded project doesn't get to choose which checks run on it
        cfg = load(root / ".scgate.yml") if folder.is_dir() else load(None)
        r = scan(root, cfg, a.cache, a.advisory_db, lambda s: print(f"checking: {s}", file=sys.stderr))
        d = decide(r.findings, None, cfg, errors=r.errors)
        a.output.write_text(page.html(d, repo=name or root.name, link=f"https://github.com/{name}" if name else "",
                                      commit=commit, root=root, scanners=r.stats["scanners"]))
    print(f"{len(d.blocking)} would block, {len(d.advisory)} to review. Dashboard: {a.output}")
    for e in d.errors:
        print(f"did not finish: {e}", file=sys.stderr)
    return 2 if d.errors else 0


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
    g.add_argument("--html", type=Path, help="write the dashboard as one HTML file")
    g.add_argument("--root", type=Path, help="the scanned folder, so the dashboard can show the code")
    g.add_argument("--repo", default="", help="owner/name, for links to GitHub")
    g.add_argument("--commit", default="", help="commit those links should point to")
    o = sub.add_parser("report", help="scan a folder or a GitHub link and write the dashboard")
    o.add_argument("target", help="a folder, or https://github.com/owner/name")
    o.add_argument("-o", "--output", type=Path, default=Path("scgate-report.html"))
    v = sub.add_parser("serve", help="open a local page where you paste GitHub links")
    v.add_argument("--port", type=int, default=8765)
    for x in (o, v):
        x.add_argument("--advisory-db", type=Path, action="append")
        x.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "scgate")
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
        if a.cmd == "serve":
            serve.run(a.port, a.cache, a.advisory_db)
            return 0
        if a.cmd == "report":
            return _report(a)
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
            a.html.write_text(page.html(d, repo=a.repo, link=f"https://github.com/{a.repo}" if a.repo else "",
                                        commit=a.commit, root=a.root, base=base["findings"] if base else None,
                                        scanners=head.get("stats", {}).get("scanners")))
        return 0 if d.passed else 1
    except (ConfigError, OSError, KeyError, ValueError, subprocess.SubprocessError, tools.ScanError) as e:
        print(f"scgate: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
