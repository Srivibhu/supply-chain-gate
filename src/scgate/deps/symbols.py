"""Work out which functions an advisory affects by comparing the code before and after its fix commit.

A definition whose AST changed, or that the fix removed, is an affected symbol. Comparing ASTs rather
than diff lines means comments, formatting and docstrings never count.
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import tempfile
import warnings
from pathlib import Path

import yaml

FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_SKIP = re.compile(r"(^|/)(tests?|testing|docs?|examples?|benchmarks?|scripts|tools)/|(^|/)(test_[^/]*|conftest|setup)\.py$")
MINER_VERSION = "v3"   # change this whenever mining changes, or old cached answers live on
NATIVE = "(native code)"   # marks a fix that also changed compiled code, so the Python list is incomplete
_NATIVE = re.compile(r"\.(c|cc|cpp|h|hpp|pyx|pxd|rs|go|f90)$")
_IGNORED_NAMES = re.compile(r"__\w+__|(?i:version|version_info|release|build_date)")


def _strip(node: ast.AST) -> str:
    node = ast.parse(ast.unparse(node))
    for n in ast.walk(node):
        body = getattr(n, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) and isinstance(
                body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            body[0].value.value = ""
    return ast.dump(node)


def definitions(source: str) -> dict[str, str]:
    """Qualified name -> normalised AST, for functions, methods, class attributes and module variables."""
    out: dict[str, str] = {}

    def walk(body, prefix=""):
        for st in body:
            if isinstance(st, FUNC):
                out[prefix + st.name] = out.get(prefix + st.name, "") + _strip(st)
            elif isinstance(st, ast.ClassDef) and not prefix:
                attrs = [s for s in st.body if not isinstance(s, FUNC)
                         and not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
                shell = ast.ClassDef(st.name, st.bases, st.keywords, attrs or [ast.Pass()],
                                     st.decorator_list, type_params=[])
                out[st.name] = _strip(ast.fix_missing_locations(shell))
                walk([s for s in st.body if isinstance(s, FUNC)], st.name + ".")
            elif isinstance(st, (ast.Assign, ast.AnnAssign)) and not prefix:
                targets = st.targets if isinstance(st, ast.Assign) else [st.target]
                for t in targets:
                    if isinstance(t, ast.Name) and not _IGNORED_NAMES.fullmatch(t.id):
                        out[t.id] = out.get(t.id, "") + _strip(st)
            elif not prefix:
                for name in ("body", "orelse", "finalbody"):
                    walk(getattr(st, name, []) or [])
                for h in getattr(st, "handlers", []) or []:
                    walk(h.body)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        walk(ast.parse(source).body)
    return out


def changed_symbols(before: str, after: str) -> set[str]:
    a, b = definitions(before), definitions(after)
    return {name for name, body in a.items() if b.get(name) != body}


def _git(cwd: Path, *args: str, timeout: int = 90) -> str:
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, check=True, timeout=timeout,
                          capture_output=True, text=True, errors="replace").stdout


def mine_commit(repo: str, sha: str) -> dict[str, list[str]]:
    """File path -> changed symbols. Fetches two commits, no history and only the blobs it reads."""
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        try:
            _git(d, "init", "-q")
            _git(d, "fetch", "-q", "--depth", "2", "--filter=blob:none", repo, sha)
            _git(d, "config", "remote.origin.url", repo)
            _git(d, "config", "remote.origin.promisor", "true")
            head = _git(d, "rev-parse", "FETCH_HEAD").strip()
            names = _git(d, "diff", "--no-renames", "--diff-filter=MD", "--name-only", f"{head}^1", head).split("\n")
            out = {}
            for f in names:
                if _NATIVE.search(f) and not _SKIP.search(f):
                    out.setdefault(NATIVE, []).append(f)
                if not f.endswith(".py") or _SKIP.search(f):
                    continue
                before = _git(d, "show", f"{head}^1:{f}")
                try:
                    after = _git(d, "show", f"{head}:{f}")
                except subprocess.CalledProcessError:
                    after = ""
                try:
                    if syms := changed_symbols(before, after):
                        out[f] = sorted(syms)
                except (SyntaxError, ValueError, RecursionError):
                    continue
            return out
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return {}


class SymbolSource:
    """Curated entries first, then the on-disk cache, then the fix commits."""

    def __init__(self, curated: Path | None = None, cache: Path | None = None, miner=mine_commit):
        raw = yaml.safe_load(curated.read_text()) if curated and curated.exists() else {}
        self.curated, self.cache, self.miner = raw or {}, cache, miner

    def lookup(self, adv) -> tuple[dict[str, list[str]], str]:
        for key in (adv.id, *adv.aliases):
            if key in self.curated:
                return {m: list(s) for m, s in self.curated[key]["symbols"].items()}, "curated"
        merged: dict[str, set[str]] = {}
        for repo, sha in adv.fix_commits[:6]:
            for f, syms in self._mined(repo, sha).items():
                merged.setdefault(f, set()).update(syms)
        return {f: sorted(s) for f, s in merged.items()}, "fix commit" if merged else "none"

    def barriers(self, adv) -> frozenset[str]:
        """Curated wrappers that call an affected function with safe arguments."""
        return frozenset(n for key in (adv.id, *adv.aliases) if key in self.curated
                         for n in self.curated[key].get("safe_wrappers", []))

    def _mined(self, repo: str, sha: str) -> dict[str, list[str]]:
        slug = f"{repo.split('github.com/')[-1].replace('/', '__')}__{sha[:12]}.json"
        file = self.cache / MINER_VERSION / slug if self.cache else None
        if file and file.exists():
            return json.loads(file.read_text())
        got = self.miner(repo, sha)
        if file and got:                       # failures are not cached, so they are retried
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(json.dumps(got, indent=1))
        return got
