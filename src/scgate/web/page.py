"""Build the dashboard: one HTML file that holds the findings and the code around them, and loads nothing else."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from .. import __version__, guide
from ..gate import Decision
from ..models import Finding

HERE = Path(__file__).parent
WHOLE_FILE = 1500           # lines; longer files are cut to the parts that matter
AROUND = 12
BUDGET = 6_000_000          # characters of code in one page
HIDDEN = "[hidden: this line may hold a credential]"
KEY = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_\w{30,}|github_pat_\w{30,}|sk-[\w-]{20,}|xox[abprs]-[\w-]{10,}|sk_live_\w{16,}"
                 r"|AIza[\w-]{30,}")
OWN_REPO = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+")


def _spots(f: Finding) -> list[tuple[str, int]]:
    return [(f.path, f.line), *((x["path"], x["line"]) for x in f.extra.get("steps", []))]


def _read(root: Path, rel: str) -> list[str] | None:
    """A file from the scanned folder. A link that points out of it is refused, since the repository may be hostile."""
    p = root / rel
    try:
        if not p.resolve().is_relative_to(root.resolve()) or not p.is_file() or p.stat().st_size > 3_000_000:
            return None
        return p.read_text(encoding="utf-8", errors="replace").split("\n")
    except OSError:
        return None


def _hide(lines: list[str], flagged: set[int]) -> list[str]:
    out, inside = [], False
    for i, text in enumerate(lines, 1):
        begins = "-----BEGIN" in text and "PRIVATE KEY" in text
        inside = inside or begins
        out.append(HIDDEN if inside or i in flagged or KEY.search(text) else text[:400])
        if "-----END" in text:
            inside = False
    return out


def code(root: Path, findings: list[Finding]) -> dict[str, list]:
    """path -> [[first line number, [lines]], ...]"""
    wanted: dict[str, set[int]] = {}
    secret: dict[str, set[int]] = {}
    for f in findings:
        for path, line in _spots(f):
            wanted.setdefault(path, set()).add(line)
        if f.scanner == "secrets":
            # detect-secrets can be one line off inside YAML blocks, so hide the neighbours there too
            near = (-1, 0, 1) if f.path.endswith((".yml", ".yaml")) else (0,)
            secret.setdefault(f.path, set()).update(f.line + n for n in near)
    out: dict[str, list] = {}
    used = 0
    for path, marks in wanted.items():
        lines = _read(root, path)
        if lines is None:
            continue
        lines = _hide(lines, secret.get(path, set()))
        size = sum(map(len, lines))
        if len(lines) <= WHOLE_FILE and used + size < BUDGET:
            out[path] = [[1, lines]]
            used += size
            continue
        parts: list = []
        for n in sorted(marks):
            a, b = max(1, n - AROUND), min(len(lines), n + AROUND)
            if parts and a <= parts[-1][0] + len(parts[-1][1]):
                first = parts[-1][0]
                parts[-1][1] = lines[first - 1:b]
            elif a <= b:
                parts.append([a, lines[a - 1:b]])
        size = sum(len(t) for _, chunk in parts for t in chunk)
        if used + size < BUDGET:
            out[path] = parts
            used += size
    return out


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version.split("-")[0].split("+")[0])[:4])


def upgrade(have: str, fixed: list[str]) -> str:
    """The smallest listed fix above the installed version, on the same major version when there is one."""
    mine = _numbers(have)
    later = sorted((v for v in fixed if _numbers(v) > mine), key=_numbers)
    return next((v for v in later if _numbers(v)[:1] == mine[:1]), later[0] if later else "")


def _item(f: Finding, state: str) -> dict:
    n = guide.cwe(f)
    steps = f.extra.get("steps") or []
    return {"id": f.fingerprint, "scanner": f.scanner, "rule": f.rule_id, "sev": f.severity.name.lower(), "state": state,
            "path": f.path, "line": max(f.line, 1), "msg": f.message, "code": f.snippet, "cwe": n or None,
            "reach": f.reach.value if f.reach else None, "guide": guide.key(f), "steps": steps if len(steps) > 1 else [],
            "trace": f.trace if f.scanner == "deps" else [], "unsure": f.extra.get("sure") is False,
            "pkg": f.extra.get("package"), "ver": f.extra.get("version"),
            "fixed": upgrade(str(f.extra.get("version", "")), f.extra.get("fixed") or []),
            "aliases": (f.extra.get("aliases") or [])[:4]}


def data(d: Decision, *, repo: str = "", link: str = "", commit: str = "", root: Path | None = None,
         base: list[Finding] | None = None, scanners: dict[str, int] | None = None) -> dict:
    groups = {"blocking": d.blocking, "review": d.advisory, "existing": d.existing, "unreachable": d.suppressed,
              "waived": d.waived}
    now = [f for g in groups.values() for f in g]
    seen = {f.fingerprint for f in now}
    items = [_item(f, state) for state, g in groups.items() for f in g]
    items += [_item(f, "fixed") for f in base or [] if f.fingerprint not in seen and f.severity > 0]
    keys = {x["guide"] for x in items if x["guide"]}
    return {"repo": repo, "commit": commit, "link": link if OWN_REPO.fullmatch(link) else "", "passed": d.passed,
            "compared": base is not None, "when": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"), "version": __version__,
            "errors": d.errors, "scanners": scanners or {}, "items": items, "files": code(root, now) if root else {},
            "guides": {k: guide.lookup(k) for k in keys}}


def _inline(text: str) -> tuple[str, str]:
    """A script or style body and the hash that lets the page's own policy accept it."""
    return text, "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def fill(name: str, values: dict[str, str]) -> str:
    css, css_hash = _inline((HERE / "style.css").read_text())
    js, js_hash = _inline((HERE / f"{name}.js").read_text())
    page = (HERE / f"{name}.html").read_text()
    # data goes in last, so nothing in it can be taken for one of these markers
    for k, v in {"CSS": css, "JS": js, "CSS_HASH": css_hash, "JS_HASH": js_hash}.items():
        page = page.replace(f"%%{k}%%", v)
    for k, v in values.items():
        page = page.replace(f"%%{k}%%", v)
    return page


def html(d: Decision, **kw) -> str:
    # "<" is escaped so that code from the repository can't close the script tag it sits in
    return fill("report", {"DATA": json.dumps(data(d, **kw)).replace("<", "\\u003c")})
