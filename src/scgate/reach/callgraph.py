"""A lazy, conservative reference graph over Python source. Nothing here imports or runs analysed code.

Nodes are strings:
  "pkg.mod"            module body (runs on import)
  "pkg.mod:func"       function;  "pkg.mod:Class.method" method;  "pkg.mod:Class" class
  "pkg.mod:NAME"       module-level variable

Edges carry a kind, strongest first:
  EXACT     the name resolved and is called here, or first-party code mentions it at all
  REF       library code passes the function around (a filter table, a CLI registration) without calling it
  DISPATCH  `x.foo()` where the type of x is unknown: links to every `foo` on a class that is live so far
            (rapid type analysis)
Every unresolved `.foo()` goes through one hub node, "*.foo", which links on to each live `foo`. Linking
callers to methods directly would need callers x methods edges and ran out of memory on large projects.
Only EXACT paths prove reachability. REF and DISPATCH paths mean "can't rule it out".
"""
from __future__ import annotations

import ast
import heapq
import re
import sys
import warnings
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

EXACT, REF, DISPATCH = "exact", "ref", "dispatch"
_RANK = {EXACT: 2, REF: 1, DISPATCH: 0}
_BUILTIN_LITERALS = (ast.Constant, ast.List, ast.Dict, ast.Set, ast.Tuple, ast.JoinedStr, ast.ListComp,
                     ast.DictComp, ast.SetComp)
_BUILTIN_TYPES = {"str", "bytes", "int", "float", "list", "dict", "set", "tuple", "frozenset", "bytearray"}
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
DOTTED = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)+(:[A-Za-z_]\w*)?")
# Programs that run the app rather than being imported by it. If one is installed, all of it is an entry point.
RUNNERS = ("uvicorn", "gunicorn", "hypercorn", "daphne", "waitress", "celery", "rq", "granian")
MAX_SOURCE = 100_000_000   # bytes of source kept parsed; 40 MB took about 1.4 GB of memory
MAX_NODES = 400_000   # beyond this the graph is cut short and nothing is called unreachable
EXTERNAL = object()   # a value known to be a builtin: its methods are not ours


@dataclass
class ClassInfo:
    qual: str
    node: ast.ClassDef
    module: Module
    methods: dict[str, ast.AST] = field(default_factory=dict)
    self_types: dict[str, list[ast.expr]] = field(default_factory=lambda: defaultdict(list))


@dataclass
class Module:
    name: str
    path: Path
    tree: ast.Module
    is_pkg: bool
    imports: dict[str, list[tuple[str, str | None]]] = field(default_factory=lambda: defaultdict(list))
    stars: list[str] = field(default_factory=list)
    funcs: dict[str, ast.AST] = field(default_factory=dict)
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    variables: dict[str, list[ast.expr]] = field(default_factory=lambda: defaultdict(list))


class SourceIndex:
    """Finds and parses modules on demand from first-party roots and unpacked wheels."""

    def __init__(self, first_party: Path, site: Path | None = None, exclude=lambda p: False):
        self.first_party, self.site = first_party, site
        self.roots: list[Path] = [first_party]
        if (first_party / "src").is_dir():
            self.roots.insert(0, first_party / "src")
        self.exclude = exclude
        self._cache: dict[str, Module | None] = {}
        self.parse_errors: list[str] = []
        self.parsed_bytes = 0
        self.skipped: list[str] = []       # modules left out because of MAX_SOURCE
        self._exports: dict = {}
        self._mros: dict = {}
        self._where: dict = {}

    def locate(self, name: str) -> tuple[Path, bool] | None:
        if name not in self._where:
            self._where[name] = self._locate(name)
        return self._where[name]

    def _locate(self, name: str) -> tuple[Path, bool] | None:
        if not name or not all(name.split(".")):
            return None
        rel = Path(*name.split("."))
        for root in [*self.roots, *([self.site] if self.site else [])]:
            if (root / rel / "__init__.py").is_file():
                return root / rel / "__init__.py", True
            if (root / rel).with_suffix(".py").is_file():
                return (root / rel).with_suffix(".py"), False
        return None

    def get(self, name: str) -> Module | None:
        if name not in self._cache:
            self._cache[name] = None
            if hit := self.locate(name):
                self._cache[name] = self._parse(name, *hit)
        return self._cache[name]

    def first_party_modules(self) -> list[str]:
        out = []
        for p in sorted(self.first_party.rglob("*.py")):
            rel = p.relative_to(self.first_party)
            if any(part.startswith(".") or part in ("node_modules", "venv") for part in rel.parts[:-1]):
                continue
            if p.is_symlink() or self.exclude(rel.as_posix()):
                continue
            base = next((r for r in self.roots if p.is_relative_to(r)), self.first_party)
            parts = list(p.relative_to(base).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            name = ".".join(parts) or "__init__"
            if name not in self._cache:
                self._cache[name] = self._parse(name, p, p.name == "__init__.py")
            if self._cache[name]:
                out.append(name)
        return out

    def _parse(self, name: str, path: Path, is_pkg: bool) -> Module | None:
        try:
            size = path.stat().st_size
            if self.parsed_bytes + size > MAX_SOURCE:
                self.skipped.append(name)
                return None
            self.parsed_bytes += size
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")                # bad escapes in other people's code
                tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, RecursionError, OSError) as e:
            self.parse_errors.append(f"{path}: {type(e).__name__}")
            return None
        mod = Module(name, path, tree, is_pkg)
        self._scan_body(mod, tree.body)
        return mod

    def _scan_body(self, mod: Module, body: list[ast.stmt]) -> None:
        for st in body:
            if isinstance(st, (ast.Import, ast.ImportFrom)):
                self.bind_import(mod, st, mod.imports, mod.stars)
            elif isinstance(st, FUNC):
                mod.funcs[st.name] = st
            elif isinstance(st, ast.ClassDef):
                mod.classes[st.name] = self._class(mod, st)
            elif isinstance(st, ast.Assign):
                for t in st.targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            mod.variables[n.id].append(st.value)
            elif isinstance(st, (ast.AnnAssign, ast.AugAssign)) and isinstance(st.target, ast.Name):
                if st.value:
                    mod.variables[st.target.id].append(st.value)
            else:  # if / try / with / for at module level: every branch may bind names
                for name in ("body", "orelse", "finalbody"):
                    self._scan_body(mod, getattr(st, name, []) or [])
                for h in getattr(st, "handlers", []) or []:
                    self._scan_body(mod, h.body)

    def _class(self, mod: Module, node: ast.ClassDef) -> ClassInfo:
        ci = ClassInfo(f"{mod.name}:{node.name}", node, mod)
        for st in ast.walk(node):
            if isinstance(st, FUNC) and st in node.body:
                ci.methods[st.name] = st
            elif isinstance(st, ast.Assign):
                for t in st.targets:
                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        ci.self_types[t.attr].append(st.value)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Attribute):
                if isinstance(st.target.value, ast.Name) and st.target.value.id == "self":
                    ci.self_types[st.target.attr].append(st.annotation)
        return ci

    @staticmethod
    def bind_import(mod: Module, st, table, stars) -> None:
        if isinstance(st, ast.Import):
            for a in st.names:
                if a.asname:
                    table[a.asname].append((a.name, None))
                else:
                    table[a.name.split(".")[0]].append((a.name.split(".")[0], None))
            return
        base = SourceIndex.absolute(mod, st)
        for a in st.names:
            if a.name == "*":
                stars.append(base)
            else:
                table[a.asname or a.name].append((base, a.name))

    @staticmethod
    def absolute(mod: Module, st: ast.ImportFrom) -> str:
        if not st.level:
            return st.module or ""
        parts = mod.name.split(".")
        drop = st.level - (1 if mod.is_pkg else 0)
        parts = parts[: len(parts) - drop] if drop else parts
        return ".".join([*parts, *([st.module] if st.module else [])])

    # ---- name resolution: a dotted name inside a module -> list of nodes it may denote ----
    def export(self, module: str, name: str, seen: frozenset = frozenset()) -> list[tuple]:
        """Follow re-exports. Returns ("func"|"class"|"var"|"module", module_name, name) tuples."""
        if (module, name) in seen:
            return []
        if not seen:
            if (module, name) not in self._exports:
                self._exports[module, name] = self._export(module, name, seen)
            return self._exports[module, name]
        return self._export(module, name, seen)

    def _export(self, module: str, name: str, seen: frozenset) -> list[tuple]:
        seen = seen | {(module, name)}
        mod = self.get(module)
        out: list[tuple] = []
        if mod:
            if name in mod.funcs:
                out.append(("func", module, name))
            if name in mod.classes:
                out.append(("class", module, name))
            for src, item in mod.imports.get(name, []):
                out += [("module", src, None)] if item is None else self.export(src, item, seen)
            if name in mod.variables:
                out.append(("var", module, name))
            if not out:
                for star in mod.stars:
                    out += self.export(star, name, seen)
        if not out and self.locate(f"{module}.{name}"):
            out.append(("module", f"{module}.{name}", None))
        return out

    def mro(self, ci: ClassInfo, seen: tuple = ()) -> list[ClassInfo]:
        """Depth-first base order. Close enough to C3 for lookup; differs only for unusual diamonds."""
        if ci.qual in seen:
            return []
        if not seen and ci.qual in self._mros:
            return self._mros[ci.qual]
        out = [ci]
        for b in ci.node.bases:
            for base in self.resolve_static(ci.module, b):
                if base[0] == "class":
                    out += [c for c in self.mro(self.get(base[1]).classes[base[2]], (*seen, ci.qual))
                            if c not in out]
        if not seen:
            self._mros[ci.qual] = out
        return out

    def submodules(self, package: str) -> list[str]:
        hit = self.locate(package)
        if not hit or not hit[1]:
            return [package] if hit else []
        folder = hit[0].parent
        out = []
        for p in sorted(folder.rglob("*.py")):
            parts = list(p.relative_to(folder).with_suffix("").parts)
            if {"tests", "test", "migrations"} & set(parts):
                continue
            if parts[-1] == "__init__":
                parts.pop()
            out.append(".".join([package, *parts]))
        return out

    def resolve_static(self, mod: Module, expr: ast.expr) -> list[tuple]:
        if isinstance(expr, ast.Subscript):
            return self.resolve_static(mod, expr.value)
        if isinstance(expr, ast.Name):
            return self.export(mod.name, expr.id)
        if isinstance(expr, ast.Attribute):
            out = []
            for kind, m, _ in self.resolve_static(mod, expr.value):
                if kind == "module":
                    out += self.export(m, expr.attr)
            return out
        return []


@dataclass
class Graph:
    edges: dict[str, dict[str, str]] = field(default_factory=lambda: defaultdict(dict))
    sites: dict[tuple[str, str], tuple[str, int]] = field(default_factory=dict)
    nodes: set[str] = field(default_factory=set)
    dynamic: list[str] = field(default_factory=list)  # first-party eval/exec/import_module(variable)
    self_loading: set[str] = field(default_factory=set)  # packages whose reached code imports computed names
    incomplete: list[str] = field(default_factory=list)  # nodes too deeply nested to analyse

    def path(self, roots, targets, kinds=(EXACT,), barriers=frozenset()) -> list[str] | None:
        """Path from any root to any target over the given edge kinds.

        Search never leaves a barrier node: those are wrappers known to call the target safely.
        Weak edges cost 1000 steps, so the path shown has as few guesses as possible, then is shortest.
        """
        targets, best, prev, heap = set(targets), {}, {}, []
        for i, r in enumerate(dict.fromkeys(roots)):
            best[r], prev[r] = 0, None
            heapq.heappush(heap, (0, i, r))
        tick = len(heap)
        while heap:
            cost, _, n = heapq.heappop(heap)
            if cost > best[n]:
                continue
            if n in targets:
                out = []
                while n is not None:
                    out.append(n)
                    n = prev[n]
                return out[::-1]
            if n in barriers:
                continue
            for m, kind in self.edges.get(n, {}).items():
                if kind not in kinds:
                    continue
                c = cost + (1 if kind == EXACT else 1000)
                if c < best.get(m, 1 << 60):
                    best[m], prev[m] = c, n
                    tick += 1
                    heapq.heappush(heap, (c, tick, m))
        return None


class Builder:
    def __init__(self, index: SourceIndex):
        self.ix, self.g = index, Graph()
        self.queue: deque[str] = deque()
        self.live: dict[str, ClassInfo] = {}
        self.live_methods: dict[str, set[str]] = defaultdict(set)   # method name -> method nodes on live classes
        self.called_names: set[str] = set()                         # names with a hub, "*.name"
        self.prefixes: set[str] = set()                             # hubs for getattr(x, f"visit_{y}"), "*.visit_*"
        self.fp: set[str] = set()
        self.facts: dict[tuple, list] = {}

    def build(self) -> Graph:
        sys.setrecursionlimit(max(sys.getrecursionlimit(), 12000))   # long operator chains nest deeply
        roots = self.ix.first_party_modules()
        self.fp = set(roots)
        for name in roots:                       # every first-party function is treated as callable
            mod = self.ix.get(name)
            self.add(name)
            for f in mod.funcs:
                self.add(f"{name}:{f}")
            for c, ci in mod.classes.items():
                self.add(f"{name}:{c}")
                for m in ci.methods:
                    self.add(f"{name}:{c}.{m}")
        for runner in RUNNERS:
            if self.ix.site and self.ix.locate(runner) and runner.split(".")[0] not in self.fp:
                for name in self.ix.submodules(runner):
                    if mod := self.ix.get(name):
                        self.add(name)
                        for f in mod.funcs:
                            self.add(f"{name}:{f}")
                        for c, ci in mod.classes.items():
                            self.add(f"{name}:{c}")
                            for m in ci.methods:
                                self.add(f"{name}:{c}.{m}")
        self.roots = list(self.queue)
        while self.queue:
            node = self.queue.popleft()
            if len(self.g.nodes) > MAX_NODES:
                self.g.incomplete.append("the graph (too large)")
                break
            try:
                self.visit(node)
            except RecursionError:
                self.g.incomplete.append(node)
        if self.ix.skipped:
            self.g.incomplete.append(f"{len(self.ix.skipped)} modules (project too large)")
        return self.g

    def once(self, key, make) -> list:
        """Compute a fact a single time. Recursion sees an empty list, which ends it."""
        if key not in self.facts:
            self.facts[key] = []
            self.facts[key] = make()
        return self.facts[key]

    def add(self, node: str) -> None:
        if node not in self.g.nodes:
            self.g.nodes.add(node)
            self.queue.append(node)

    def edge(self, a: str, b: str, kind: str, line: int = 0) -> None:
        if a == b:
            return
        old = self.g.edges[a].get(b)
        if old is not None and _RANK[old] >= _RANK[kind]:
            return
        self.g.edges[a][b] = kind
        mod = self.ix.get(a.split(":")[0])
        if mod:
            self.g.sites[(a, b)] = (str(mod.path), line)
        self.add(b)

    # ---- visiting one node ----
    def visit(self, node: str) -> None:
        modname, _, qual = node.partition(":")
        mod = self.ix.get(modname)
        if mod is None:
            return
        if not qual:
            if "." in modname:                                 # importing a.b runs a/__init__ first
                self.edge(node, modname.rpartition(".")[0], EXACT)
            Walker(self, mod, node, None).module_body(mod.tree.body)
            return
        self.edge(node, modname, EXACT)                        # code in a module implies its body ran
        head, _, meth = qual.partition(".")
        if meth and head in mod.classes:
            ci = mod.classes[head]
            if meth in ci.methods:
                Walker(self, mod, node, ci).function(ci.methods[meth])
        elif head in mod.classes:
            self.class_live(node, mod.classes[head])
        elif head in mod.funcs:
            Walker(self, mod, node, None).function(mod.funcs[head])

    def class_live(self, node: str, ci: ClassInfo) -> None:
        if ci.qual in self.live:
            return
        self.live[ci.qual] = ci
        seen = set()
        for base in self.ix.mro(ci):
            if base is not ci:
                self.edge(node, base.qual, EXACT, ci.node.lineno)
            for name in base.methods:
                if name in seen:
                    continue
                seen.add(name)
                target = f"{base.qual}.{name}"
                if name in ("__init__", "__new__", "__post_init__"):
                    self.edge(node, target, EXACT, ci.node.lineno)   # constructing the class runs these
                elif name.startswith("__") and name.endswith("__"):
                    self.edge(node, target, DISPATCH, ci.node.lineno)  # operators, with, iteration
                elif target not in self.live_methods[name]:
                    self.live_methods[name].add(target)
                    if name in self.called_names:
                        self.edge(f"*.{name}", target, EXACT)
                    for prefix in self.prefixes:
                        if name.startswith(prefix):
                            self.edge(f"*.{prefix}*", target, EXACT)

    def dispatch(self, caller: str, name: str, line: int) -> None:
        self.edge(caller, f"*.{name}", DISPATCH, line)         # the weak step; hub to method adds no doubt
        if name not in self.called_names:
            self.called_names.add(name)
            for target in list(self.live_methods[name]):
                self.edge(f"*.{name}", target, EXACT)


    def dispatch_prefix(self, caller: str, prefix: str, line: int) -> None:
        self.edge(caller, f"*.{prefix}*", DISPATCH, line)
        if prefix not in self.prefixes:
            self.prefixes.add(prefix)
            for name, targets in list(self.live_methods.items()):
                if name.startswith(prefix):
                    for t in list(targets):
                        self.edge(f"*.{prefix}*", t, EXACT)


class Walker(ast.NodeVisitor):
    """Walks one function, method or module body and adds its outgoing edges."""

    def __init__(self, b: Builder, mod: Module, node: str, cls: ClassInfo | None):
        self.b, self.ix, self.mod, self.node, self.cls = b, b.ix, mod, node, cls
        self.local_imports: dict = defaultdict(list)
        self.locals: dict[str, list] = defaultdict(list)     # name -> value expressions / ("ann", expr)
        self.shadow: set[str] = set()
        self.self_name: str | None = None
        self.memo: dict[int, list] = {}
        self.called: set[int] = set()                         # ids of expressions in call position

    def module_body(self, body) -> None:
        for st in body:
            if isinstance(st, FUNC):                          # the def runs; its body does not
                self.called |= {id(d) for d in st.decorator_list}
                for e in [*st.decorator_list, *st.args.defaults, *[d for d in st.args.kw_defaults if d]]:
                    self.visit(e)
                if st.decorator_list:                         # a decorator receives the function
                    self.b.edge(self.node, f"{self.mod.name}:{st.name}",
                                EXACT if self.mod.name in self.b.fp else REF, st.lineno)
            elif isinstance(st, ast.ClassDef):
                for e in [*st.decorator_list, *st.bases, *[k.value for k in st.keywords]]:
                    self.visit(e)
                self.module_class(st)
            elif isinstance(st, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                if isinstance(st, ast.If) and self.never_on_import(st.test):
                    self.module_body(st.orelse)
                    continue
                for f in ("test", "iter"):
                    if e := getattr(st, f, None):
                        self.visit(e)
                for i in getattr(st, "items", []):
                    self.visit(i.context_expr)
                for f in ("body", "orelse", "finalbody"):
                    self.module_body(getattr(st, f, []))
                for h in getattr(st, "handlers", []):
                    self.module_body(h.body)
            else:
                self.visit(st)

    def never_on_import(self, test: ast.expr) -> bool:
        """Library code under `if __name__ == "__main__"` or `if TYPE_CHECKING` does not run on import."""
        text = ast.unparse(test)
        if "TYPE_CHECKING" in text and not text.startswith("not "):
            return True
        return "__name__ ==" in text and self.mod.name not in self.b.fp

    def module_class(self, cls: ast.ClassDef) -> None:
        for st in cls.body:
            if isinstance(st, FUNC):
                self.called |= {id(d) for d in st.decorator_list}
                for e in [*st.decorator_list, *st.args.defaults]:
                    self.visit(e)
            else:
                self.visit(st)

    def function(self, fn) -> None:
        a = fn.args
        params = [*a.posonlyargs, *a.args, *a.kwonlyargs, *([a.vararg] if a.vararg else []),
                  *([a.kwarg] if a.kwarg else [])]
        static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in fn.decorator_list)
        if self.cls and params and not static:
            self.self_name = params[0].arg
        for p in params:
            self.shadow.add(p.arg)
            if p.annotation is not None:
                self.locals[p.arg].append(("ann", p.annotation))
        for n in ast.walk(fn):
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                stars: list = []
                self.ix.bind_import(self.mod, n, self.local_imports, stars)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.locals[t.id].append(n.value)
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
                self.locals[n.target.id].append(("ann", n.annotation))
            elif isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
                self.locals[n.optional_vars.id].append(n.context_expr)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                self.shadow.add(n.id)
        declared = {x for n in ast.walk(fn) if isinstance(n, ast.Global) for x in n.names}
        self.shadow |= set(self.locals)
        self.shadow -= declared
        for name in declared:
            self.locals.pop(name, None)
        for st in fn.body:
            self.visit(st)

    # ---- resolution inside this scope ----
    def resolve(self, e: ast.expr) -> list:
        """What an expression may denote: tuples from export(), ("instance", mod, cls), ("method", node)."""
        key = id(e[1]) if isinstance(e, tuple) else id(e)
        if key not in self.memo:
            self.memo[key] = []                                # a cycle (x = x.next) resolves to nothing
            self.memo[key] = self._resolve(e)
        return self.memo[key]

    def _resolve(self, e) -> list:
        if isinstance(e, tuple):                               # ("ann", annotation)
            return self.annotation(e[1])
        if isinstance(e, ast.Await):
            return self.resolve(e.value)
        if isinstance(e, ast.Name):
            if e.id == self.self_name and self.cls:
                return [("instance", self.cls.module.name, self.cls.node.name)]
            if e.id in self.local_imports:
                out = []
                for src, item in self.local_imports[e.id]:
                    out += [("module", src, None)] if item is None else self.ix.export(src, item)
                return out
            if e.id in self.shadow:
                out = []
                for v in self.locals.get(e.id, []):
                    out += self.resolve(v)
                return out
            hits = self.ix.export(self.mod.name, e.id)
            if not hits and e.id in _BUILTIN_TYPES:
                return [EXTERNAL]
            return hits
        if isinstance(e, ast.Attribute):
            out = []
            for v in self.expand(self.resolve(e.value)):
                if v is EXTERNAL:
                    out.append(EXTERNAL)
                elif v[0] == "module":
                    out += self.ix.export(v[1], e.attr)
                elif v[0] in ("class", "instance"):
                    out += self.member(v, e.attr)
            return out
        if isinstance(e, ast.Call):
            if isinstance(e.func, ast.Name) and e.func.id == "super" and self.cls:
                return [("super", self.cls.module.name, self.cls.node.name)]
            if self.is_dynamic_import(e) and e.args and isinstance(e.args[0], ast.Constant):
                return [("module", str(e.args[0].value), None)]
            out = []
            for v in self.expand(self.resolve(e.func)):
                if v is EXTERNAL:
                    out.append(EXTERNAL)
                elif v[0] == "class":
                    out.append(("instance", v[1], v[2]))
                elif v[0] == "func":
                    out += self.returns(v[1], self.ix.get(v[1]).funcs[v[2]], None)
                elif v[0] == "method":
                    m, q = v[1].split(":")
                    c, meth = q.split(".")
                    ci = self.ix.get(m).classes[c]
                    out += self.returns(m, ci.methods[meth], ci)
            return out
        if isinstance(e, (ast.IfExp,)):
            return self.resolve(e.body) + self.resolve(e.orelse)
        if isinstance(e, ast.BoolOp):
            return [x for v in e.values for x in self.resolve(v)]
        if isinstance(e, _BUILTIN_LITERALS):
            return [EXTERNAL]
        return []

    def expand(self, vals: list) -> list:
        """Replace a module variable with what was assigned to it (session = Session())."""
        out = []
        for v in vals:
            if v is not EXTERNAL and v[0] == "var":
                out += self.b.once(("var", v[1], v[2]), lambda v=v: self.variable(v[1], v[2]))
            elif v is not EXTERNAL and v[0] == "super":
                bases = self.ix.mro(self.ix.get(v[1]).classes[v[2]])[1:]
                if bases:
                    out.append(("instance", bases[0].module.name, bases[0].node.name))
            else:
                out.append(v)
        return out

    def variable(self, module: str, name: str) -> list:
        mod = self.ix.get(module)
        w = Walker(self.b, mod, mod.name, None)
        return [x for val in mod.variables[name][:4] for x in w.expand(w.resolve(val))]

    def member(self, v, attr: str) -> list:
        ci = self.ix.get(v[1]).classes[v[2]]
        for c in self.ix.mro(ci):
            if attr in c.methods:
                return [("method", f"{c.qual}.{attr}", None)]
            if attr in c.self_types:
                return self.b.once(("attr", c.qual, attr), lambda c=c: self.attribute(c, attr))
        return []

    def attribute(self, c: ClassInfo, attr: str) -> list:
        w = Walker(self.b, c.module, self.node, c)
        w.self_name = "self"
        init = c.methods.get("__init__")
        for p in init.args.args if init else []:               # def __init__(self, session: Session)
            if p.annotation is not None:
                w.locals[p.arg].append(("ann", p.annotation))
                w.shadow.add(p.arg)
        return [x for val in c.self_types[attr][:4] for x in (w.resolve(val) or w.annotation(val))]

    def annotation(self, a) -> list:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            try:
                a = ast.parse(a.value, mode="eval").body
            except SyntaxError:
                return []
        if isinstance(a, ast.BinOp):                           # A | None
            return self.annotation(a.left) + self.annotation(a.right)
        if isinstance(a, ast.Subscript):
            base = getattr(a.value, "id", getattr(a.value, "attr", ""))
            if base in ("Optional", "Annotated"):
                inner = a.slice.elts[0] if isinstance(a.slice, ast.Tuple) else a.slice
                return self.annotation(inner)
            return self.annotation(a.value)
        if isinstance(a, ast.Name) and a.id in _BUILTIN_TYPES:
            return [EXTERNAL]
        return [("instance", h[1], h[2]) for h in self.ix.resolve_static(self.mod, a) if h[0] == "class"]

    def returns(self, module: str, fn, ci) -> list:
        return self.b.once(("ret", module, id(fn)), lambda: self._returns(module, fn, ci))

    def _returns(self, module: str, fn, ci) -> list:
        w = Walker(self.b, self.ix.get(module), self.node, ci)
        if ci and fn.args.args:
            w.self_name = fn.args.args[0].arg
        if fn.returns is not None and (hit := w.annotation(fn.returns)):
            return hit
        out = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name):
                w.locals[n.targets[0].id].append(n.value)
                w.shadow.add(n.targets[0].id)
        for n in ast.walk(fn):
            if isinstance(n, ast.Return) and n.value is not None:
                out += w.resolve(n.value)
        return list(dict.fromkeys(out))[:6]

    @staticmethod
    def is_dynamic_import(e: ast.Call) -> bool:
        f = e.func
        return (isinstance(f, ast.Attribute) and f.attr == "import_module") or (
            isinstance(f, ast.Name) and f.id in ("import_module", "__import__"))

    # ---- turning references into edges ----
    def link(self, vals: list, line: int, called: bool = True) -> bool:
        kind = EXACT if called or self.mod.name in self.b.fp else REF
        hit = False
        for v in vals:
            if v is EXTERNAL:
                hit = True
            elif v[0] in ("func", "class", "var"):
                self.b.edge(self.node, f"{v[1]}:{v[2]}", EXACT if v[0] == "var" else kind, line)
                hit = True
            elif v[0] == "method":
                m, q = v[1].split(":")
                cls, name = q.split(".")
                decorated = self.ix.get(m).classes[cls].methods[name].decorator_list
                self.b.edge(self.node, v[1], EXACT if decorated else kind, line)   # reading a property calls it
                hit = True
            elif v[0] == "module":
                if self.ix.locate(v[1]):
                    self.b.edge(self.node, v[1], EXACT, line)
                hit = True
        return hit

    def visit_Name(self, n: ast.Name) -> None:
        if isinstance(n.ctx, ast.Load) and n.id != self.self_name and n.id not in self.locals:
            self.link(self.resolve(n), n.lineno, id(n) in self.called)

    def visit_Attribute(self, n: ast.Attribute) -> None:
        vals = self.resolve(n)
        owner = self.expand(self.resolve(n.value))
        if not self.link(vals, n.lineno, id(n) in self.called) and not self.known_external(n.value):
            self.b.dispatch(self.node, n.attr, n.lineno)
        elif any(o is not EXTERNAL and o[0] == "instance" for o in owner):
            self.b.dispatch(self.node, n.attr, n.lineno)       # a subclass may override it
        self.visit(n.value)

    def visit_Constant(self, n: ast.Constant) -> None:
        """Settings often name code as text: "django.middleware.csrf.CsrfViewMiddleware", "app.wsgi:main"."""
        if not isinstance(n.value, str) or self.mod.name not in self.b.fp or not DOTTED.fullmatch(n.value):
            return
        name = n.value.replace(":", ".")
        head, _, last = name.rpartition(".")
        if self.ix.locate(name):
            package = self.ix.locate(name + ".apps") is not None        # a Django app: the framework loads it all
            for sub in self.ix.submodules(name) if package else [name]:
                self.b.edge(self.node, sub, EXACT, n.lineno)
                self.everything_in(sub, n.lineno)
        elif self.ix.locate(head):
            for h in self.ix.export(head, last):
                if h[0] in ("func", "class"):
                    self.b.edge(self.node, f"{h[1]}:{h[2]}", EXACT, n.lineno)
                if h[0] == "class":
                    for c in self.ix.mro(self.ix.get(h[1]).classes[h[2]]):
                        for m in c.methods:                              # called by the framework, unseen
                            self.b.edge(self.node, f"{c.qual}.{m}", DISPATCH, n.lineno)

    def everything_in(self, module: str, line: int) -> None:
        if mod := self.ix.get(module):
            for f in mod.funcs:
                self.b.edge(self.node, f"{module}:{f}", DISPATCH, line)
            for c, ci in mod.classes.items():
                self.b.edge(self.node, f"{module}:{c}", DISPATCH, line)
                for m in ci.methods:
                    self.b.edge(self.node, f"{module}:{c}.{m}", DISPATCH, line)

    def known_external(self, e: ast.expr) -> bool:
        """True for names imported from modules we hold no source for (stdlib, C extensions)."""
        while isinstance(e, (ast.Attribute, ast.Call)):
            e = e.value if isinstance(e, ast.Attribute) else e.func
        if not isinstance(e, ast.Name) or e.id in self.shadow:
            return False
        srcs = self.local_imports.get(e.id) or self.mod.imports.get(e.id) or []
        return bool(srcs) and all(self.ix.locate(s.split(".")[0]) is None for s, _ in srcs)

    def visit_Call(self, n: ast.Call) -> None:
        self.called.add(id(n.func))
        name = n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", "")
        if self.is_dynamic_import(n):
            if n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                self.link([("module", n.args[0].value, None)], n.lineno)
            else:
                self.note_dynamic(n, "import of a computed name")
        elif isinstance(n.func, ast.Name) and name in ("eval", "exec"):
            self.note_dynamic(n, name)
        elif isinstance(n.func, ast.Name) and name == "getattr" and len(n.args) > 1:
            if isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str):
                fake = ast.copy_location(ast.Attribute(n.args[0], n.args[1].value, ast.Load()), n)
                self.visit_Attribute(fake)
            else:
                self.computed_getattr(n)
        self.generic_visit(n)

    def computed_getattr(self, n: ast.Call) -> None:
        """getattr(thing, name): when thing is known, any of its functions might be the one.

        A fixed start, as in getattr(self, f"visit_{kind}"), links to every live method that shares it.
        """
        if prefix := self.fixed_start(n.args[1]):
            self.b.dispatch_prefix(self.node, prefix, n.lineno)
        for v in self.expand(self.resolve(n.args[0])):
            if v is EXTERNAL:
                continue
            if v[0] == "module" and (mod := self.ix.get(v[1])):
                names = [*mod.funcs, *mod.classes, *mod.imports]
                hits = [h for x in names for h in self.ix.export(v[1], x) if h[0] in ("func", "class")]
                for h in hits:
                    self.b.edge(self.node, f"{h[1]}:{h[2]}", DISPATCH, n.lineno)
            elif v[0] in ("instance", "class"):
                for c in self.ix.mro(self.ix.get(v[1]).classes[v[2]]):
                    for m in c.methods:
                        self.b.edge(self.node, f"{c.qual}.{m}", DISPATCH, n.lineno)

    @staticmethod
    def fixed_start(e: ast.expr) -> str:
        if isinstance(e, ast.JoinedStr) and e.values:
            e = e.values[0]
        elif isinstance(e, ast.BinOp):                         # "visit_" + x   or   "visit_%s" % x
            e = e.left
        text = e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else ""
        text = text.split("%")[0]
        return text if len(text) > 2 else ""

    def note_dynamic(self, n, what: str) -> None:
        if self.mod.name in self.b.fp:
            self.b.g.dynamic.append(f"{self.mod.path}:{n.lineno} {what}")
        elif "import" in what:
            self.b.g.self_loading.add(self.mod.name.split(".")[0])

    def visit_Import(self, n: ast.Import) -> None:
        for a in n.names:
            if self.ix.locate(a.name):
                self.b.edge(self.node, a.name, EXACT, n.lineno)

    def visit_ImportFrom(self, n: ast.ImportFrom) -> None:
        base = self.ix.absolute(self.mod, n)
        if self.ix.locate(base):
            self.b.edge(self.node, base, EXACT, n.lineno)
        for a in n.names:
            if self.ix.locate(f"{base}.{a.name}"):
                self.b.edge(self.node, f"{base}.{a.name}", EXACT, n.lineno)
