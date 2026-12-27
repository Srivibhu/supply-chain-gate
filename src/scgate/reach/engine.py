"""Turn affected symbols plus a graph into one of four verdicts."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..deps.symbols import NATIVE
from ..models import Reach
from .callgraph import DISPATCH, EXACT, REF, Builder, SourceIndex


@dataclass
class Verdict:
    reach: Reach
    trace: list[str] = field(default_factory=list)
    reason: str = ""
    symbols: list[str] = field(default_factory=list)


class Engine:
    def __init__(self, index: SourceIndex):
        self.ix = index
        b = Builder(index)
        self.graph = b.build()
        self.roots = b.roots

    def nodes_for(self, file_or_module: str, symbols: list[str]) -> list[str]:
        """Map 'src/jinja2/sandbox.py' or 'jinja2.sandbox' plus names to graph nodes that exist in source."""
        mod = file_or_module
        if mod.endswith(".py"):
            parts = mod[:-3].split("/")
            if parts[-1] == "__init__":
                parts.pop()
            candidates = [".".join(parts[i:]) for i in range(len(parts))]
        else:
            candidates = [mod]
        for name in candidates:
            if name and self.ix.site and self.ix.locate(name) and (m := self.ix.get(name)):
                if not m.path.is_relative_to(self.ix.site):
                    continue
                out = []
                for s in symbols:
                    head, _, meth = s.partition(".")
                    if s == "*":
                        out.append(name)
                    elif (head in m.classes and (not meth or meth in m.classes[head].methods)) or (
                            not meth and (head in m.funcs or head in m.variables)):
                        out.append(f"{name}:{s}")
                return out
        return []

    def judge(self, symbols: dict[str, list[str]], source: str, barriers=frozenset()) -> Verdict:
        if not symbols:
            return Verdict(Reach.UNKNOWN, reason="no affected-function data for this advisory")
        native = symbols.get(NATIVE)
        targets = [n for f, syms in symbols.items() if f != NATIVE for n in self.nodes_for(f, syms)]
        if not targets:
            return Verdict(Reach.UNKNOWN, reason="affected functions not found in the installed source")
        if p := self.graph.path(self.roots, targets, (EXACT,), barriers):
            return Verdict(Reach.REACHABLE, self.render(p), f"path found; symbols from {source}", targets)
        if p := self.graph.path(self.roots, targets, (EXACT, REF, DISPATCH), barriers):
            return Verdict(Reach.POSSIBLE, self.render(p),
                           f"path depends on a call that can't be resolved; symbols from {source}", targets)
        if self.graph.dynamic:
            return Verdict(Reach.UNKNOWN, reason="no path, but the app runs dynamic code at "
                           + self.graph.dynamic[0].rsplit("/", 1)[-1], symbols=targets)
        if native:
            return Verdict(Reach.UNKNOWN, reason=f"no path, but the fix also changed compiled code ({native[0]})",
                           symbols=targets)
        if self.graph.incomplete:
            return Verdict(Reach.UNKNOWN, reason=f"no path, but {self.graph.incomplete[0]} could not be analysed",
                           symbols=targets)
        for t in targets:                                      # dns.rdata picks dns.rdtypes.IN.A by name
            module = t.split(":")[0]
            if module.split(".")[0] in self.graph.self_loading and module not in self.graph.nodes:
                return Verdict(Reach.UNKNOWN, symbols=targets,
                               reason=f"no path, but {module.split('.')[0]} loads its own modules by computed name")
        return Verdict(Reach.NOT_REACHABLE, reason=f"no path; symbols from {source}", symbols=targets)

    def render(self, path: list[str]) -> list[str]:
        out = []
        for i, (a, b) in enumerate(zip(path, path[1:], strict=False)):
            if a.startswith("*."):                             # a hub is an implementation detail
                continue
            file, line = self.graph.sites.get((a, b), ("", 0))
            for root in [*self.ix.roots, self.ix.site]:
                if root and file.startswith(str(root)):
                    file = file[len(str(root)) + 1:]
                    break
            kind = self.graph.edges[a][b]
            mark = "" if kind == EXACT else f" ({kind})"
            shown = path[i + 2] if b.startswith("*.") else b
            out.append(f"{a} -> {shown}{mark}" + (f"  [{file}:{line}]" if line else ""))
        return out or path
