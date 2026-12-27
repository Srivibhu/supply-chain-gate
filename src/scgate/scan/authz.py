"""Checks that need to compare functions with each other, which a single-pattern rule can't do.

inconsistent-auth: a FastAPI or Flask route on /things/{id} has no login check, but another route on that resource does.
oauth-login-without-state: a function builds an OAuth authorization-code URL and never mentions `state`.
"""
from __future__ import annotations

import ast
import re
import warnings
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity

METHODS = {"get", "post", "put", "patch", "delete", "route"}
AUTH = re.compile(r"(?i)user|auth|token|admin|permission|principal|login|credential|api_?key|require_|scope")
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class Route:
    file: str
    line: int
    method: str
    path: str
    guarded: bool
    text: str

    @property
    def resource(self) -> str:
        """'/api/sessions/{id}/events' -> '/api/sessions/'. A bare '/{id}' is only comparable within its own file."""
        head = re.split(r"[{<]", self.path)[0]
        return head if head.strip("/") else f"{self.file}:{head}"


def _text(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _guards(node: ast.AST | None) -> bool:
    """True for Depends(require_user), Security(...) and similar, but not Depends(get_db)."""
    for n in ast.walk(node) if node is not None else ():
        if isinstance(n, ast.Call):
            name = getattr(n.func, "id", getattr(n.func, "attr", ""))
            if name == "Security" or (name == "Depends" and n.args and AUTH.search(ast.unparse(n.args[0]))):
                return True
    return False


def _protected(fn) -> bool:
    a = fn.args
    if any(_guards(d) for d in [*a.defaults, *a.kw_defaults]):
        return True
    for p in [*a.posonlyargs, *a.args, *a.kwonlyargs]:
        if p.annotation is not None:
            note = ast.unparse(p.annotation)
            # Annotated[User, Depends(x)], or an alias for it such as CurrentUser
            if _guards(p.annotation) or re.search(r"(?i)current_?(active_?)?user|authed|authenticated", note):
                return True
    # some apps check by hand inside the function
    return any(isinstance(n, ast.Call) and re.search(
        r"(?i)(current_user|authenticate|authori[sz]e|require_\w*(user|auth|admin)|verify_\w*(token|key|signature))",
        ast.unparse(n.func)) for n in ast.walk(fn))


def _modules(root: Path, excluded: Callable[[str], bool]):
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink() or excluded(rel) or "/." in f"/{rel}" or "node_modules" in rel:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                source = p.read_text(errors="replace")
                yield rel, source, ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, OSError):
            continue


def _routes(rel: str, tree: ast.Module, lines: list[str]) -> list[Route]:
    routers: dict[str, tuple[str, bool]] = {}
    for st in ast.walk(tree):
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call) and isinstance(st.targets[0], ast.Name):
            kind = getattr(st.value.func, "id", getattr(st.value.func, "attr", ""))
            if kind in ("Flask", "Blueprint"):
                routers[st.targets[0].id] = (_text(_kw(st.value, "url_prefix")), False)
            if kind in ("APIRouter", "FastAPI"):
                routers[st.targets[0].id] = (_text(_kw(st.value, "prefix")), _guards(_kw(st.value, "dependencies")))
    for fn in ast.walk(tree):                                  # a Flask hook that checks every request
        if isinstance(fn, FUNC):
            hooks = [d for d in fn.decorator_list if getattr(d, "attr", "") == "before_request"]
            if hooks and (len(fn.decorator_list) > 1 or AUTH.search(ast.unparse(fn))):
                for d in hooks:
                    name = ast.unparse(d.value)
                    routers[name] = (routers.get(name, ("", False))[0], True)
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, FUNC):
            continue
        for d in fn.decorator_list:
            if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in METHODS
                    and isinstance(d.func.value, ast.Name) and d.func.value.id in routers):
                continue
            prefix, all_guarded = routers[d.func.value.id]
            path = prefix + _text(d.args[0] if d.args else _kw(d, "path"))
            others = [x for x in fn.decorator_list if x is not d]
            safe = (all_guarded or _guards(_kw(d, "dependencies")) or _protected(fn)
                    or any(AUTH.search(ast.unparse(x)) for x in others if getattr(getattr(x, "func", x), "attr", "")
                           not in METHODS))
            method = "ANY" if d.func.attr == "route" else d.func.attr.upper()
            out.append(Route(rel, d.lineno, method, path, safe, lines[d.lineno - 1].strip()[:200]))
    return out


def scan(root: Path, excluded: Callable[[str], bool] = lambda p: False) -> list[Finding]:
    routes: list[Route] = []
    found: list[Finding] = []
    guarded_modules: set[str] = set()
    global_auth = False
    for rel, source, tree in _modules(root, excluded):
        lines = source.split("\n")
        if "fastapi" in source or "flask" in source:
            routes += _routes(rel, tree, lines)
            origin = {a.asname or a.name: (n.module or "").split(".")[-1] or a.name for n in ast.walk(tree)
                      if isinstance(n, ast.ImportFrom) for a in n.names}
            for n in ast.walk(tree):
                if not isinstance(n, ast.Call):
                    continue
                name = getattr(n.func, "attr", getattr(n.func, "id", ""))
                if name == "include_router" and n.args and _guards(_kw(n, "dependencies")):
                    target = n.args[0]
                    guarded_modules.add(target.value.id if isinstance(target, ast.Attribute) and isinstance(
                        target.value, ast.Name) else origin.get(getattr(target, "id", ""), ""))
                elif (name == "FastAPI" and _guards(_kw(n, "dependencies"))) or (
                        name == "add_middleware" and n.args and re.search(r"(?i)auth", ast.unparse(n.args[0]))):
                    global_auth = True
        if re.search(r"response_type", source) and "authorize" in source:
            for fn in ast.walk(tree):
                if isinstance(fn, FUNC):
                    body = ast.get_source_segment(source, fn) or ""
                    if (re.search(r"""response_type["']?\s*[=:,]\s*["']?code\b""", body) and "authorize" in body
                            and "state" not in body):
                        found.append(Finding("authz", "oauth-login-without-state", Severity.MEDIUM,
                                             "This OAuth login sends no state value, so an attacker can make a victim "
                                             "finish a login the attacker started.", rel, fn.lineno,
                                             lines[fn.lineno - 1].strip()[:200], extra={"cwe": "CWE-352"}))
    if global_auth:
        return found
    groups: dict[str, list[Route]] = defaultdict(list)
    for r in routes:
        r.guarded = r.guarded or Path(r.file).stem in guarded_modules
        if re.search(r"[{<]", r.path):
            groups[r.resource].append(r)
    for group in groups.values():
        peer = next((r for r in group if r.guarded), None)
        for r in group:
            if peer and not r.guarded:
                found.append(Finding("authz", "inconsistent-auth", Severity.MEDIUM,
                                     f"{r.method} {r.path} has no login check, but {peer.method} {peer.path} "
                                     f"({peer.file}:{peer.line}) does. Check that it should be public.",
                                     r.file, r.line, r.text, extra={"cwe": "CWE-862", "owasp": "A01:2025"}))
    return found
