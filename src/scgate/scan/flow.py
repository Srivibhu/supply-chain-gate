"""Follow request data through Python code to the calls it can break.

The engine steps through each function the way Python would, but with "abstract" values: it tracks where a value came
from, which characters have been cleaned out of it, and its exact value when that is known. That lets it

  * skip a branch that can never run,
  * keep the entries of a dict or list apart (d["a"] can be safe while d["b"] is not),
  * step into other functions and classes of the same project,
  * notice checks such as `if not path.startswith(root): return`.

A value that went through code we can't see still counts, but the finding drops one severity level.
The list of dangerous calls was modelled on CodeQL's Python queries (MIT) and Bandit (Apache-2.0).
"""
from __future__ import annotations

import ast
import re
import warnings
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from ..models import Finding, Severity

FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
MAX_DEPTH = 4            # how many project functions deep to follow a call
MAX_STEPS = 60_000       # per entry function; running out is reported, never hidden

RULES = {   # kind: (rule id, severity, CWE, message)
    "sql": ("flow-sql-injection", Severity.HIGH, 89, "Request data becomes part of a SQL query. Use bound parameters."),
    "cmd": ("flow-command-injection", Severity.HIGH, 78, "Request data reaches a shell. Pass a list and no shell."),
    "code": ("flow-code-injection", Severity.HIGH, 94, "Request data is run as Python code or as a template."),
    "path": ("flow-path-traversal", Severity.HIGH, 22,
             "Request data chooses a file path. Resolve it and check it stays inside one folder."),
    "probe": ("flow-file-probe", Severity.MEDIUM, 22,
              "Request data chooses a path that is tested for existence, so a caller can learn which files exist."),
    "ssrf": ("flow-ssrf", Severity.HIGH, 918, "Request data chooses the server this code calls. Allow only known hosts."),
    "redirect": ("flow-open-redirect", Severity.MEDIUM, 601, "Request data chooses the redirect target."),
    "xpath": ("flow-xpath-injection", Severity.HIGH, 643, "Request data becomes part of an XPath query."),
    "ldap": ("flow-ldap-injection", Severity.HIGH, 90, "Request data becomes part of an LDAP query."),
    "xxe": ("flow-xml-external-entities", Severity.HIGH, 611,
            "Request data goes to an XML parser with external entities on, so it can read server files."),
    "html": ("flow-reflected-html", Severity.MEDIUM, 79, "Request data is sent back as HTML without escaping."),
    "pickle": ("flow-unsafe-deserialization", Severity.HIGH, 502,
               "Request data is loaded with a format that can run code. Use JSON or yaml.safe_load."),
    "session_key": ("flow-session-key", Severity.MEDIUM, 501, "Request data chooses which session entry is written."),
    "session_value": ("flow-session-value", Severity.LOW, 501,
                      "Request data is stored in the session unchecked. Fine for preferences, not for identity."),
    "random": ("flow-predictable-secret", Severity.MEDIUM, 330,
               "A token, password or session value comes from the random module, which can be predicted. Use secrets."),
    "cookie": ("flow-cookie-secure-off", Severity.MEDIUM, 614, "This cookie is also sent over plain HTTP."),
}
ALL = frozenset(RULES) - {"random"}
REQUEST_ATTRS = {"args", "form", "values", "json", "data", "files", "headers", "cookies", "query_string", "stream",
                 "view_args", "path", "full_path", "referrer", "GET", "POST", "FILES", "META", "COOKIES", "body",
                 "query_params", "path_params", "get_json", "get_data", "url", "match_info", "query", "rel_url"}
ROUTES = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket", "head", "options"}
SAFE_TYPES = {"int", "float", "bool", "UUID", "date", "datetime", "Decimal"}
FRAMEWORK_TYPES = re.compile(r"(Session|BackgroundTasks|Response|Redis|Engine|Connection|Settings|Service|User)$")
SECRET_NAME = re.compile(r"(?i)^(.*_)?(token|secret|password|passwd|session_?id|otp|csrf|nonce|salt|api_?key)$")
SESSION_NAME = re.compile(r"(?i)(session|token|cookie)s?$")

STR_METHODS = {"strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "encode", "decode", "split",
               "rsplit", "splitlines", "join", "format", "replace", "removeprefix", "removesuffix", "partition",
               "rpartition", "get", "getlist", "get_all", "getall", "pop", "keys", "values", "items", "copy", "read",
               "to_dict", "dict", "model_dump", "json", "form", "body", "text", "stream", "casefold", "expandtabs",
               "group", "groups", "as_posix", "resolve", "absolute", "expanduser", "joinpath", "with_suffix", "zfill"}
BOOL_METHODS = {"startswith", "endswith", "isdigit", "isalnum", "isalpha", "isnumeric", "isidentifier", "exists", "is_file",
                "is_dir", "is_relative_to", "hexdigest", "digest", "count", "index", "find", "__len__", "is_absolute"}
CLEAN_CALLS = {**dict.fromkeys(["int", "float", "bool", "len", "isinstance", "hash", "id", "ord", "round", "sum",
                                "uuid.UUID", "abs", "hasattr", "callable", "type", "hashlib.md5", "hashlib.sha1", "hashlib.sha256",  # noqa: E501
                                "werkzeug.security.generate_password_hash", "werkzeug.security.check_password_hash"], ALL),
               **dict.fromkeys(["html.escape", "markupsafe.escape", "flask.escape", "django.utils.html.escape",
                                "bleach.clean", "nh3.clean", "flask.jsonify", "json.dumps", "flask.render_template", "flask.redirect",  # noqa: E501
                                "flask.send_file", "flask.send_from_directory", "django.shortcuts.render"], {"html"}),
               **dict.fromkeys(["os.path.basename", "werkzeug.utils.secure_filename", "werkzeug.utils.safe_join",
                                "flask.safe_join"], {"path", "probe"}),
               "shlex.quote": {"cmd"}, "urllib.parse.quote_plus": {"path", "probe", "redirect", "ssrf", "html", "xpath"},
               "urllib.parse.urlencode": {"redirect", "ssrf", "html"},
               "ldap3.utils.conv.escape_filter_chars": {"ldap"}, "ldap3.utils.dn.escape_rdn": {"ldap"},
               "ldap.filter.escape_filter_chars": {"ldap"}, "ldap.dn.escape_dn_chars": {"ldap"},
               "flask.url_for": ALL, "django.urls.reverse": ALL}
KEEPS = {"str", "bytes", "repr", "list", "tuple", "dict", "set", "sorted", "reversed", "next", "iter", "enumerate", "zip",
         "copy.copy", "copy.deepcopy", "json.loads", "os.path.join", "os.path.normpath",
         "os.path.abspath", "os.path.realpath", "os.path.expanduser", "os.fspath", "pathlib.Path", "pathlib.PurePath",
         "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.urlparse", "urllib.parse.urljoin",
         "urllib.parse.parse_qs", "urllib.parse.urlsplit", "base64.b64decode", "base64.b64encode",
         "base64.urlsafe_b64decode", "base64.urlsafe_b64encode", "sqlalchemy.text", "typing.cast", "getattr", "format",
         "urllib.request.url2pathname", "markupsafe.Markup", "codecs.decode", "codecs.encode", "max", "min", "vars"}

# dotted call -> (kind, positional index, keyword names)
SINKS = {
    **dict.fromkeys(["os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                     "asyncio.create_subprocess_shell"], ("cmd", 0, ("cmd",))),
    **dict.fromkeys(["eval", "exec", "jinja2.Template", "flask.render_template_string"], ("code", 0, ("source",))),
    **dict.fromkeys(["open", "codecs.open", "io.open", "os.open", "flask.send_file", "fastapi.responses.FileResponse",
                     "starlette.responses.FileResponse", "django.http.FileResponse", "shutil.rmtree", "shutil.copy",
                     "shutil.copyfile", "shutil.move", "os.remove", "os.unlink", "os.listdir", "os.rmdir", "aiofiles.open",
                     "os.makedirs", "os.mkdir"], ("path", 0, ("file", "path", "path_or_file", "filename_or_fp", "src"))),
    **dict.fromkeys(["os.path.exists", "os.path.isfile"], ("probe", 0, ("path",))),
    **dict.fromkeys([f"{m}.{v}" for m in ("requests", "httpx") for v in ("get", "post", "put", "patch", "delete", "head")],
                    ("ssrf", 0, ("url",))),
    **dict.fromkeys(["requests.request", "httpx.request", "httpx.stream"], ("ssrf", 1, ("url",))),
    **dict.fromkeys(["urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve"],
                    ("ssrf", 0, ("url",))),
    **dict.fromkeys(["flask.redirect", "werkzeug.utils.redirect", "django.shortcuts.redirect",
                     "django.http.HttpResponseRedirect",
                     "fastapi.responses.RedirectResponse", "starlette.responses.RedirectResponse"],
                    ("redirect", 0, ("location", "url"))),
    **dict.fromkeys(["pickle.loads", "pickle.load", "dill.loads", "jsonpickle.decode", "yaml.unsafe_load", "marshal.loads",
                     "joblib.load"], ("pickle", 0, ())),
    "lxml.etree.XPath": ("xpath", 0, ("path",)), "elementpath.select": ("xpath", 1, ("path",)),
    "elementpath.iter_select": ("xpath", 1, ("path",)), "sqlalchemy.text": ("sql", 0, ("text",)),
    **dict.fromkeys(["fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse", "markupsafe.Markup",
                     "django.utils.safestring.mark_safe"], ("html", 0, ("content",))),
}
METHOD_SINKS = {"execute": "sql", "executemany": "sql", "executescript": "sql", "exec_driver_sql": "sql", "raw": "sql",
                "xpath": "xpath", "from_string": "code"}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir", "mkdir", "iterdir"}
XML_PARSE = {"xml.dom.minidom.parseString", "xml.dom.minidom.parse", "xml.sax.parseString", "xml.sax.parse",
             "lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML"}


class _Unknown:
    def __repr__(self):
        return "?"

    def __deepcopy__(self, _):
        return self


U = _Unknown()


@dataclass
class Val:
    """What we know about a value. `taint` maps a kind ("request" or "random") to the file and line it came from."""
    taint: dict[str, tuple[str, int]] = field(default_factory=dict)
    clean: frozenset = frozenset()      # kinds of sink this value is safe for
    sure: bool = True                   # False once it has been through code we can't see
    const: object = U
    keys: dict | None = None            # dict-like, by known key; "*" holds the rest
    seq: list | None = None             # list-like, in order
    cls: str = ""                       # dotted type, when known
    attrs: dict | None = None           # fields of an instance of a project class
    after_prefix: bool = False          # fixed text comes first, so the start can't be chosen
    fixed_host: bool = False
    of: str = ""                        # the variable a parsed URL came from
    xxe: bool = False

    def with_(self, **kw) -> Val:
        return replace(self, **kw)

    def whole(self) -> Val:
        """The value as one piece, entries included."""
        parts = [*(self.keys or {}).values(), *(self.seq or ())]
        if not parts:
            return self
        return merge([Val(self.taint, self.clean, self.sure), *(p.whole() for p in parts)])


def merge(vals: list[Val]) -> Val:
    """All of these mixed together: tainted if any is, clean only for what every tainted one is clean for."""
    dirty = [v for v in vals if v.taint]
    if not dirty:
        return Val()
    taint: dict[str, tuple[str, int]] = {}
    for v in dirty:
        for k, line in v.taint.items():
            taint.setdefault(k, line)
    return Val(taint, frozenset.intersection(*(v.clean for v in dirty)), all(v.sure for v in dirty))


def join(a: Val, b: Val) -> Val:
    """The value after two possible paths meet."""
    if a is b:
        return a
    out = merge([a, b])
    if a.const is not U and type(a.const) is type(b.const) and a.const == b.const:
        out.const = a.const
    if a.keys is not None and b.keys is not None:
        out = Val(keys={k: join(a.keys.get(k, Val()), b.keys.get(k, Val())) for k in [*a.keys, *b.keys]})
    elif a.seq is not None and b.seq is not None:
        if len(a.seq) == len(b.seq):
            out = Val(seq=[join(x, y) for x, y in zip(a.seq, b.seq, strict=True)])
        else:
            out = merge([a.whole(), b.whole()])
    elif any(v.keys or v.seq for v in (a, b)):
        out = merge([a.whole(), b.whole()])
    out.cls = a.cls if a.cls == b.cls else a.cls or b.cls
    out.xxe = a.xxe or b.xxe
    out.attrs = a.attrs or b.attrs
    dirty = [v for v in (a, b) if v.taint]
    out.after_prefix = bool(dirty) and all(v.after_prefix for v in dirty)
    out.fixed_host = bool(dirty) and all(v.fixed_host for v in dirty)
    out.of = a.of if a.of == b.of else ""
    return out


def fork(env: dict[str, Val]) -> dict[str, Val]:
    memo: dict[int, Val] = {}

    def cp(v: Val) -> Val:
        if id(v) not in memo:
            memo[id(v)] = new = replace(v)
            new.keys = {k: cp(x) for k, x in v.keys.items()} if v.keys is not None else None
            new.seq = [cp(x) for x in v.seq] if v.seq is not None else None
            new.attrs = {k: cp(x) for k, x in v.attrs.items()} if v.attrs is not None else None
        return memo[id(v)]
    return {k: cp(v) for k, v in env.items()}


@dataclass
class Module:
    path: str
    name: str
    tree: ast.Module
    lines: list[str]
    names: dict[str, str] = field(default_factory=dict)        # imported name -> dotted path
    funcs: dict[str, ast.AST] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    all_funcs: list = field(default_factory=list)              # methods and nested functions too
    roots: set[str] = field(default_factory=set)               # top-level packages imported anywhere


def _imports(nodes, module: str, is_package: bool, names: dict[str, str]) -> None:
    for n in nodes:
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    names[a.asname] = a.name
                else:
                    names[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom):
            base = n.module or ""
            if n.level:
                parts = module.split(".")
                up = n.level - 1 if is_package else n.level
                base = ".".join([*parts[:len(parts) - up], *([n.module] if n.module else [])])
            for a in n.names:
                names[a.asname or a.name] = f"{base}.{a.name}" if base else a.name


class Project:
    def __init__(self, root: Path, excluded: Callable[[str], bool]):
        self.modules: list[Module] = []
        self.by_suffix: dict[str, list[Module]] = defaultdict(list)
        for p in sorted(root.rglob("*.py")):
            rel = p.relative_to(root).as_posix()
            if excluded(rel) or p.is_symlink() or not p.is_file() or p.stat().st_size > 2_000_000:
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    src = p.read_text(encoding="utf-8", errors="replace")
                    tree = ast.parse(src)
            except (SyntaxError, ValueError, RecursionError):
                continue
            name = rel[:-3].replace("/", ".").removesuffix(".__init__")
            m = Module(rel, name, tree, src.splitlines())
            _imports(tree.body, name, rel.endswith("__init__.py"), m.names)
            for n in tree.body:
                if isinstance(n, FUNC):
                    m.funcs[n.name] = n
                elif isinstance(n, ast.ClassDef):
                    m.classes[n.name] = n
            allnames: dict[str, str] = {}
            nodes = list(ast.walk(tree))
            m.all_funcs = [n for n in nodes if isinstance(n, FUNC)]
            _imports(nodes, name, rel.endswith("__init__.py"), allnames)
            m.roots = {v.split(".")[0] for v in allnames.values()}
            self.modules.append(m)
            parts = name.split(".")
            for i in range(len(parts)):
                self.by_suffix[".".join(parts[i:])].append(m)

    def find(self, dotted: str, seen: int = 0) -> tuple[Module, ast.AST] | None:
        """The function or class a dotted name points to, when exactly one project file fits."""
        mod, _, name = dotted.rpartition(".")
        hits = self.by_suffix.get(mod, [])
        if len(hits) != 1 or seen > 3:
            return None
        m = hits[0]
        if node := m.funcs.get(name) or m.classes.get(name):
            return m, node
        return self.find(m.names[name], seen + 1) if name in m.names else None


class OutOfSteps(Exception):
    pass


def _exits(body: list[ast.stmt]) -> bool:
    return bool(body) and isinstance(body[-1], ast.Return | ast.Raise | ast.Continue | ast.Break)


def _const(n: ast.AST | None):
    return n.value if isinstance(n, ast.Constant) else U


class Run:
    """Steps through one entry function and everything it calls."""

    def __init__(self, project: Project, report: Callable, fixed_path: bool = False):
        self.p, self.report, self.steps, self.fixed_path = project, report, 0, fixed_path
        self.calls: list[tuple[str, int]] = []       # where each project call we are inside of was made

    # ---- names ----
    def dotted(self, n: ast.AST, m: Module, env: dict, local: dict) -> str:
        if isinstance(n, ast.Name):
            if n.id in env and not env[n.id].cls.startswith("module:"):
                return ""
            if n.id in local:
                return local[n.id]
            if n.id in m.names:
                return m.names[n.id]
            return f"{m.name}.{n.id}" if n.id in m.funcs or n.id in m.classes else n.id
        if isinstance(n, ast.Attribute):
            base = self.dotted(n.value, m, env, local)
            return f"{base}.{n.attr}" if base else ""
        return ""

    # ---- running a function ----
    def enter(self, n: ast.Call, f: Frame, m: Module, fn, args: list[Val], kw: dict[str, Val], me: Val | None = None) -> Val:
        self.calls.append((f.m.path, n.lineno))
        out = self.call_function(m, fn, args, kw, f.depth + 1, f.stack, me)
        self.calls.pop()
        return out

    def call_function(self, m: Module, fn, args: list[Val], kw: dict[str, Val], depth: int, stack: tuple,
                      me: Val | None = None, line_from: int = 0) -> Val:
        a = fn.args
        names = [x.arg for x in [*a.posonlyargs, *a.args]]
        env: dict[str, Val] = {}
        if me is not None and names:
            env[names.pop(0)] = me
        frame = Frame(m, env, {}, depth, (*stack, fn), None)
        plain = [x.arg for x in [*a.posonlyargs, *a.args]]
        for name, d in zip(plain[len(plain) - len(a.defaults):], a.defaults, strict=True):
            env.setdefault(name, self.ev(d, frame))
        for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=True):
            env[x.arg] = self.ev(d, frame) if d else Val()
        env.update(zip(names, args, strict=False))
        for k, v in kw.items():
            if k in {x.arg for x in [*a.args, *a.kwonlyargs]}:
                env[k] = v
        for n in names:
            env.setdefault(n, Val())
        if a.vararg:
            env[a.vararg.arg] = Val(seq=list(args[len(names):]))
        if a.kwarg:
            env[a.kwarg.arg] = Val(keys={k: v for k, v in kw.items() if k not in env})
        self.block(fn.body, frame)
        return frame.result or Val()

    # ---- statements. A block returns False when nothing after it can run ----
    def block(self, body: list[ast.stmt], f: Frame) -> bool:
        return all(self.stmt(s, f) for s in body)

    def stmt(self, s: ast.stmt, f: Frame) -> bool:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise OutOfSteps
        if isinstance(s, ast.Expr):
            self.ev(s.value, f)
        elif isinstance(s, ast.Assign):
            v = self.ev(s.value, f)
            for t in s.targets:
                self.assign(t, v, f, s.value)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.ev(s.value, f), f, s.value)
        elif isinstance(s, ast.AugAssign):
            left, right = self.ev(s.target, f), self.ev(s.value, f)
            if left.seq is not None and isinstance(s.op, ast.Add):
                new = Val(seq=left.seq + right.seq) if right.seq is not None else merge([left.whole(), right.whole()])
            else:
                new = self.binop(s.op, left, right)
            self.assign(s.target, new, f, s.value)
        elif isinstance(s, ast.Return):
            v = self.ev(s.value, f) if s.value else Val()
            f.result = v if f.result is None else join(f.result, v)
            if f.html_route and s.value is not None:
                body = v.seq[0] if isinstance(s.value, ast.Tuple) and v.seq else v
                if body.keys is None and body.seq is None and not body.cls:
                    self.sink("html", body, s.value, f)
            return False
        elif isinstance(s, ast.Raise | ast.Continue | ast.Break):
            if isinstance(s, ast.Raise) and s.exc:
                self.ev(s.exc, f)
            if not isinstance(s, ast.Raise):
                f.jumps.append(fork(f.env))        # these values are still there after the loop
            return False
        elif isinstance(s, ast.If):
            return self.if_(s, f)
        elif isinstance(s, ast.For | ast.AsyncFor):
            it = self.ev(s.iter, f)
            item = self.element(it)
            self.loop(s.body, f, lambda: self.assign(s.target, item, f, s.iter))
            self.block(s.orelse, f)
        elif isinstance(s, ast.While):
            self.ev(s.test, f)
            self.loop(s.body, f, lambda: None)
            endless = _const(s.test) is True and not any(isinstance(n, ast.Break) for n in ast.walk(s))
            return not endless
        elif isinstance(s, ast.Try | ast.TryStar):
            before = fork(f.env)
            alive = self.block(s.body, f) and self.block(s.orelse, f)
            ends = [f.env] if alive else []
            for h in s.handlers:
                part = {k: join(v, before[k]) if k in before else v for k, v in fork(f.env).items()}
                g = f.at(part)
                if h.name:
                    part[h.name] = Val()
                if self.block(h.body, g):
                    ends.append(g.env)
                f.take(g)
            if ends:
                f.env = ends[0]
                for e in ends[1:]:
                    self.meet(f, e)
            return self.block(s.finalbody, f) and bool(ends)
        elif isinstance(s, ast.With | ast.AsyncWith):
            for i in s.items:
                v = self.ev(i.context_expr, f)
                if i.optional_vars is not None:
                    self.assign(i.optional_vars, v, f, i.context_expr)
            return self.block(s.body, f)
        elif isinstance(s, ast.Match):
            return self.match(s, f)
        elif isinstance(s, ast.Import | ast.ImportFrom):
            _imports([s], f.m.name, f.m.path.endswith("__init__.py"), f.local)
            for a in s.names:
                f.env.pop((a.asname or a.name).split(".")[0], None)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    f.env.pop(t.id, None)
        elif isinstance(s, ast.Assert):
            self.ev(s.test, f)
            self.learn(s.test, f, True)
        return True

    def loop(self, body: list[ast.stmt], f: Frame, start: Callable) -> None:
        before, outer, f.jumps = fork(f.env), f.jumps, []
        for _ in range(2):                          # twice, so a value built up in the loop is seen
            start()
            self.block(body, f)
            for e in f.jumps:
                self.meet(f, e)
            f.jumps = []
        self.meet(f, before)
        f.jumps = outer

    def meet(self, f: Frame, other: dict[str, Val]) -> None:
        f.env = {k: join(f.env[k], other[k]) if k in f.env and k in other else f.env.get(k) or other[k]
                 for k in [*f.env, *(k for k in other if k not in f.env)]}

    def if_(self, s: ast.If, f: Frame) -> bool:
        test = self.ev(s.test, f)
        if test.const is not U:
            return self.block(s.body if test.const else s.orelse, f)
        other = f.at(fork(f.env))
        self.learn(s.test, f, True)
        self.learn(s.test, other, False)
        a = self.block(s.body, f)
        b = self.block(s.orelse, other)
        f.take(other)
        if a and b:
            self.meet(f, other.env)
        elif b:
            f.env = other.env
        return a or b

    def match(self, s: ast.Match, f: Frame) -> bool:
        subject = self.ev(s.subject, f)

        def fits(p) -> bool | None:
            if isinstance(p, ast.MatchValue) and subject.const is not U and _const(p.value) is not U:
                return subject.const == p.value.value
            if isinstance(p, ast.MatchOr):
                r = [fits(x) for x in p.patterns]
                return True if True in r else None if None in r else False
            if isinstance(p, ast.MatchAs) and p.pattern is None:
                return True
            return None
        ends, alive, done = [], False, False
        for c in s.cases:
            hit = fits(c.pattern) if c.guard is None else None
            if hit is False:
                continue
            g = f.at(fork(f.env))
            for n in ast.walk(c.pattern):
                if isinstance(n, ast.MatchAs | ast.MatchStar) and n.name:
                    g.env[n.name] = subject.whole()
            if self.block(c.body, g):
                ends.append(g.env)
                alive = True
            f.take(g)
            if hit:
                done = True
                break
        if not done:
            ends.append(f.env)
            alive = True
        if ends:
            f.env = ends[0]
            for e in ends[1:]:
                self.meet(f, e)
        return alive

    # ---- what a passed check tells us ----
    def learn(self, t: ast.expr, f: Frame, truth: bool) -> None:
        def mark(node: ast.expr, kinds) -> None:
            while True:                         # str(x) and (x or "") are still x
                if isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Name) and node.func.id == "str":
                    node = node.args[0]
                elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
                    node = node.values[0]
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in STR_METHODS:
                    node = node.func.value
                else:
                    break
            if isinstance(node, ast.Name) and node.id in f.env:
                v = f.env[node.id]
                f.env[node.id] = v.with_(clean=v.clean | frozenset(kinds))
        if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not):
            return self.learn(t.operand, f, not truth)
        if isinstance(t, ast.BoolOp):
            if isinstance(t.op, ast.And) is truth:       # every part is known to hold (or to fail)
                for x in t.values:
                    self.learn(x, f, truth)
            return None
        if isinstance(t, ast.Compare) and len(t.ops) == 1:
            op, left, right = t.ops[0], t.left, t.comparators[0]
            inside = isinstance(op, ast.In) and truth or isinstance(op, ast.NotIn) and not truth
            outside = isinstance(op, ast.In) and not truth or isinstance(op, ast.NotIn) and truth
            equal = isinstance(op, ast.Eq) and truth or isinstance(op, ast.NotEq) and not truth
            if inside and isinstance(right, ast.Attribute) and right.attr == "parents":
                return mark(right.value, {"path", "probe"})          # root in path.parents
            if equal and isinstance(left, ast.Attribute) and left.attr == "parent":
                return mark(left.value, {"path", "probe"})
            if (inside or equal) and not self.ev(right, f).whole().taint:
                mark(left, ALL)                          # one of a fixed set of values
                if isinstance(left, ast.Attribute) and left.attr in ("netloc", "hostname") \
                        and isinstance(left.value, ast.Name) and (v := f.env.get(left.value.id)) and v.of:
                    mark(ast.Name(v.of), {"redirect", "ssrf"})
            if equal and isinstance(left, ast.Attribute) and left.attr == "netloc" and _const(right) == "" \
                    and isinstance(left.value, ast.Name) and (v := f.env.get(left.value.id)) and v.of:
                mark(ast.Name(v.of), {"redirect"})
            if outside and isinstance(text := _const(left), str):
                if text in ("../", ".."):
                    mark(right, {"dots"})                # still needs a fixed folder in front
                elif text in ("/", "\\"):
                    mark(right, {"slash"})
                elif text == "'":
                    mark(right, {"xpath"})
            return None
        if isinstance(t, ast.Call) and truth and isinstance(t.func, ast.Attribute):
            name = t.func.attr
            if name in ("isdigit", "isalnum", "isnumeric", "isidentifier", "isalpha", "isdecimal"):
                mark(t.func.value, ALL)
            elif name == "is_relative_to" or name == "startswith" and t.args and _const(t.args[0]) is U:
                mark(t.func.value, {"path", "probe"})
            elif name in ("match", "fullmatch") and t.args:     # checked against a pattern
                mark(t.args[-1], ALL)
        elif isinstance(t, ast.Call) and truth:
            called = self.dotted(t.func, f.m, f.env, f.local).rsplit(".", 1)[-1]
            if re.search(r"(?i)(safe|valid|allowed|within|inside|under|contained)", called):
                for x in t.args:
                    mark(x, ALL)
        return None

    # ---- assignment ----
    def assign(self, t: ast.expr, v: Val, f: Frame, src: ast.expr) -> None:
        if isinstance(t, ast.Name):
            f.env[t.id] = v
            if SECRET_NAME.search(t.id):
                self.sink("random", v.whole(), src, f)
        elif isinstance(t, ast.Tuple | ast.List):
            for i, x in enumerate(t.elts):
                if isinstance(x, ast.Starred):
                    self.assign(x.value, v.whole(), f, src)
                else:
                    self.assign(x, v.seq[i] if v.seq is not None and i < len(v.seq) else self.element(v), f, src)
        elif isinstance(t, ast.Attribute):
            o = self.ev(t.value, f)
            if o.attrs is not None:
                o.attrs[t.attr] = v
            if SECRET_NAME.search(t.attr):
                self.sink("random", v.whole(), src, f)
        elif isinstance(t, ast.Subscript):
            o, k = self.ev(t.value, f), self.ev(t.slice, f)
            name = self.dotted(t.value, f.m, f.env, f.local)
            if name == "flask.session" or name.endswith("request.session"):
                self.sink("session_key", k, t.slice, f)
                self.sink("session_value", v.whole(), src, f)
            if SESSION_NAME.search(ast.unparse(t.value).split(".")[-1]) \
                    or isinstance(k.const, str) and SECRET_NAME.search(k.const):
                self.sink("random", v.whole(), src, f)
            if o.seq is not None and isinstance(k.const, int) and -len(o.seq) <= k.const < len(o.seq):
                o.seq[k.const] = v
            elif isinstance(t.value, ast.Name | ast.Attribute) and not name:
                if o.keys is None:
                    o.keys = {}
                key = k.const if k.const is not U and k.const.__hash__ else "*"
                o.keys[key] = v if key != "*" else merge([o.keys.get("*", Val()), v.whole()])

    # ---- expressions ----
    def element(self, v: Val) -> Val:
        if v.seq is not None:
            out = v.seq[0] if v.seq else Val()
            for x in v.seq[1:]:
                out = join(out, x)
            return out if len(v.seq) != 1 else replace(out)
        if v.keys is not None:
            return Val()                                # looping over a dict gives its keys
        w = v.whole()
        return Val(w.taint, w.clean, w.sure)

    def item(self, o: Val, k: Val) -> Val:
        if o.keys is not None:
            if k.const is not U and k.const.__hash__:
                if k.const in o.keys:
                    return o.keys[k.const]
                rest = o.keys.get("*")
                return rest or Val(o.taint, o.clean, o.sure)
            return o.whole()
        if o.seq is not None and isinstance(k.const, int):
            return o.seq[k.const] if -len(o.seq) <= k.const < len(o.seq) else Val()
        if isinstance(o.const, str | tuple) and isinstance(k.const, int) and -len(o.const) <= k.const < len(o.const):
            return Val(const=o.const[k.const])
        w = o.whole()
        return Val(w.taint, w.clean, w.sure)

    def binop(self, op: ast.operator, a: Val, b: Val) -> Val:
        if a.const is not U and b.const is not U:
            try:
                x, y = a.const, b.const
                num = all(isinstance(z, int | float) and not isinstance(z, bool) and abs(z) < 1e9 for z in (x, y))
                if isinstance(op, ast.Add) and (num or type(x) is type(y) and isinstance(x, str | bytes | tuple)):
                    return Val(const=x + y)
                if num:
                    fn = {ast.Sub: lambda: x - y, ast.Mult: lambda: x * y, ast.Div: lambda: x / y,
                          ast.Mod: lambda: x % y, ast.FloorDiv: lambda: x // y}.get(type(op))
                    if fn:
                        return Val(const=fn())
            except (ArithmeticError, ValueError, TypeError):
                pass
        if isinstance(op, ast.Div) and ("pathlib.Path" in (a.cls, b.cls) or "request" in a.taint | b.taint):
            return self.text([a, b]).with_(cls="pathlib.Path")
        if isinstance(op, ast.Add):
            if a.seq is not None and b.seq is not None:
                return Val(seq=a.seq + b.seq)
            return self.text([a, b])
        if isinstance(op, ast.Mod):
            return self.text([a.with_(const=str(a.const).split("%")[0]) if isinstance(a.const, str) else a, b.whole()])
        return merge([a.whole(), b.whole()])

    def text(self, parts: list[Val]) -> Val:
        """Several pieces glued into one string."""
        if all(p.const is not U for p in parts):
            return Val(const="".join(str(p.const) for p in parts))
        out = merge([p.whole() for p in parts])
        head, prefixed = "", False
        for p in parts:
            if p.taint:
                out.after_prefix = prefixed or p.after_prefix
                out.fixed_host = p.fixed_host or prefixed and not re.fullmatch(r"(?i)(https?:)?//|/|https?://[\w.@-]*", head)
                break
            prefixed = prefixed or p.const is U or bool(p.const)
            head += str(p.const) if p.const is not U else "…"
        return out

    def ev(self, n: ast.expr | None, f: Frame) -> Val:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise OutOfSteps
        if n is None:
            return Val()
        if isinstance(n, ast.Constant):
            return Val(const=n.value)
        if isinstance(n, ast.Name):
            if n.id in f.env:
                return f.env[n.id]
            d = self.dotted(n, f.m, f.env, f.local)
            return Val(cls="request" if d in ("flask.request", "bottle.request", "quart.request") else "")
        if isinstance(n, ast.Attribute):
            o = self.ev(n.value, f)
            if o.cls == "request":
                if n.attr in REQUEST_ATTRS and not (n.attr == "path" and self.fixed_path):
                    return Val({"request": (f.m.path, n.lineno)})
                return Val()
            if o.attrs is not None:
                return o.attrs.get(n.attr, Val())
            if n.attr == "name" and o.cls == "pathlib.Path":
                return o.with_(clean=o.clean | {"path", "probe"}, cls="", after_prefix=False)
            w = o.whole()
            is_path = o.cls == "pathlib.Path" and n.attr == "parent"
            return Val(w.taint, w.clean, w.sure, cls="pathlib.Path" if is_path else "")
        if isinstance(n, ast.Subscript):
            o = self.ev(n.value, f)
            if isinstance(n.slice, ast.Slice):
                for x in (n.slice.lower, n.slice.upper):
                    self.ev(x, f)
                lo, hi, st = _const(n.slice.lower), _const(n.slice.upper), n.slice.step
                simple = st is None and (n.slice.lower is None or isinstance(lo, int)) \
                    and (n.slice.upper is None or isinstance(hi, int))
                cut = slice(None if lo is U else lo, None if hi is U else hi)
                if simple and isinstance(o.const, str):
                    return Val(const=o.const[cut])
                if simple and o.seq is not None:
                    return Val(seq=o.seq[cut])
                return o.whole().with_(const=U)
            return self.item(o, self.ev(n.slice, f))
        if isinstance(n, ast.Call):
            return self.call(n, f)
        if isinstance(n, ast.JoinedStr):
            return self.text([self.ev(v.value, f) if isinstance(v, ast.FormattedValue) else Val(const=v.value)
                              for v in n.values])
        if isinstance(n, ast.BinOp):
            return self.binop(n.op, self.ev(n.left, f), self.ev(n.right, f))
        if isinstance(n, ast.IfExp):
            t = self.ev(n.test, f)
            if t.const is not U:
                return self.ev(n.body if t.const else n.orelse, f)
            yes, no = f.at(fork(f.env)), f.at(fork(f.env))
            self.learn(n.test, yes, True)
            self.learn(n.test, no, False)
            return join(self.ev(n.body, yes), self.ev(n.orelse, no))
        if isinstance(n, ast.BoolOp):
            vals = [self.ev(v, f) for v in n.values]
            if all(v.const is not U for v in vals):
                stop = isinstance(n.op, ast.Or)
                return next((v for v in vals if bool(v.const) is stop), vals[-1])
            out = vals[0]
            for v in vals[1:]:
                out = join(out, v)
            return out
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand, f)
            if v.const is U:
                return Val()
            if isinstance(n.op, ast.Not):
                return Val(const=not v.const)
            return Val(const=-v.const) if isinstance(n.op, ast.USub) and isinstance(v.const, int | float) else Val()
        if isinstance(n, ast.Compare):
            a, bs = self.ev(n.left, f), [self.ev(c, f) for c in n.comparators]
            if len(bs) == 1 and a.const is not U and bs[0].const is not U:
                x, y = a.const, bs[0].const
                try:
                    fn = {ast.Eq: lambda: x == y, ast.NotEq: lambda: x != y, ast.Lt: lambda: x < y, ast.Gt: lambda: x > y,
                          ast.LtE: lambda: x <= y, ast.GtE: lambda: x >= y, ast.In: lambda: x in y,
                          ast.NotIn: lambda: x not in y, ast.Is: lambda: x is y, ast.IsNot: lambda: x is not y}
                    return Val(const=fn[type(n.ops[0])]())
                except TypeError:
                    pass
            return Val()
        if isinstance(n, ast.List | ast.Tuple | ast.Set):
            if any(isinstance(e, ast.Starred) for e in n.elts):
                return merge([self.ev(e.value if isinstance(e, ast.Starred) else e, f).whole() for e in n.elts])
            return Val(seq=[self.ev(e, f) for e in n.elts])
        if isinstance(n, ast.Dict):
            out: dict = {}
            for k, v in zip(n.keys, n.values, strict=True):
                val = self.ev(v, f)
                key = self.ev(k, f).const if k is not None else U
                if key is U or not key.__hash__:
                    out["*"] = merge([out.get("*", Val()), val.whole()])
                else:
                    out[key] = val
                    if isinstance(key, str) and SECRET_NAME.search(key):
                        self.sink("random", val.whole(), v, f)
            return Val(keys=out)
        if isinstance(n, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            g = f.at(fork(f.env))
            for c in n.generators:
                self.assign(c.target, self.element(self.ev(c.iter, g)), g, c.iter)
                for t in c.ifs:
                    self.ev(t, g)
                    self.learn(t, g, True)
            if isinstance(n, ast.DictComp):
                return Val(keys={"*": merge([self.ev(n.key, g).whole(), self.ev(n.value, g).whole()])})
            w = self.ev(n.elt, g).whole()
            return Val(w.taint, w.clean, w.sure)
        if isinstance(n, ast.Await | ast.Starred | ast.FormattedValue | ast.YieldFrom):
            return self.ev(n.value, f)
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value, f)
            self.assign(n.target, v, f, n.value)
            return v
        if isinstance(n, ast.Yield):
            return self.ev(n.value, f)
        return Val()

    # ---- calls ----
    def sink(self, kind: str, v: Val, node: ast.AST, f: Frame) -> None:
        want = "random" if kind == "random" else "request"
        if want not in v.taint or kind in v.clean:
            return
        if kind in ("path", "probe") and v.after_prefix and v.clean & {"dots", "slash"}:
            return
        if kind in ("ssrf", "redirect") and v.fixed_host:
            return
        self.report(kind, f.m, node.lineno, v.taint[want], v.sure, [getattr(x, "name", "?") for x in f.stack],
                    tuple(self.calls))

    def call(self, n: ast.Call, f: Frame) -> Val:
        args = [self.ev(a.value if isinstance(a, ast.Starred) else a, f) for a in n.args]
        kw = {k.arg or "**": self.ev(k.value, f) for k in n.keywords}
        name = self.dotted(n.func, f.m, f.env, f.local)
        me = self.ev(n.func.value, f) if isinstance(n.func, ast.Attribute) else None
        meth = n.func.attr if isinstance(n.func, ast.Attribute) else ""
        everything = [*args, *kw.values()]
        self.check(n, name, meth, me, args, kw, f)

        if me is not None and me.cls == "request":
            known = meth in REQUEST_ATTRS or meth in ("form", "json", "body")
            return Val({"request": (f.m.path, n.lineno)}) if known else Val()
        # the project's own code
        if name and f.depth < MAX_DEPTH and (hit := self.p.find(name)) and hit[1] not in f.stack:
            m, node = hit
            if not _reads_input(node) and not any(_tainted(v) for v in everything):
                return Val(cls="" if isinstance(node, FUNC) else f"{m.name}.{node.name}")
            if isinstance(node, ast.ClassDef):
                obj = Val(cls=f"{m.name}.{node.name}", attrs={})
                init = next((x for x in node.body if isinstance(x, FUNC) and x.name == "__init__"), None)
                if init is None:                            # a dataclass or model: keep what was passed in
                    w = merge([v.whole() for v in everything])
                    return Val(w.taint, w.clean, w.sure)
                self.enter(n, f, m, init, args, kw, obj)
                return obj
            return self.enter(n, f, m, node, args, kw)
        if me is not None and me.attrs is not None and me.cls and (hit := self.p.find(me.cls)):
            fn = next((x for x in hit[1].body if isinstance(x, FUNC) and x.name == meth), None)
            if fn is not None and f.depth < MAX_DEPTH and fn not in f.stack \
                    and (_reads_input(fn) or any(_tainted(v) for v in [me, *everything])):
                return self.enter(n, f, hit[0], fn, args, kw, me)
        # known library calls
        if name.startswith("random.") and name.count(".") == 1:
            if meth in ("SystemRandom", "seed", "shuffle") or meth[:1].isupper():
                return Val()
            return Val({"random": (f.m.path, n.lineno)})
        if name in CLEAN_CALLS:
            if name in ("len", "bool", "int") and len(args) == 1 and isinstance(args[0].const, str | int):
                try:
                    return Val(const={"len": len, "bool": bool, "int": int}[name](args[0].const))
                except (TypeError, ValueError):
                    return Val()
            w = merge([v.whole() for v in everything])
            if CLEAN_CALLS[name] is ALL:
                return Val({k: v for k, v in w.taint.items() if k == "random"})
            return w.with_(clean=w.clean | frozenset(CLEAN_CALLS[name]), cls="response" if name.startswith("flask.") else "")
        if name == "str" and len(args) == 1:
            a = args[0]
            return a.whole().with_(cls="", after_prefix=a.after_prefix, fixed_host=a.fixed_host,
                                   const=str(a.const) if isinstance(a.const, str | int) else U)
        if name in ("list", "tuple", "sorted", "reversed") and args and args[0].seq is not None:
            return Val(seq=list(args[0].seq))
        if name == "dict" and not args:
            return Val(keys=dict(kw))
        if name == "os.path.join" or name.startswith("pathlib.") and args:
            return self.text(args).with_(cls="pathlib.Path" if name.startswith("pathlib.") else "")
        if name in ("urllib.parse.urlparse", "urllib.parse.urlsplit") and n.args:
            return args[0].whole().with_(of=n.args[0].id if isinstance(n.args[0], ast.Name) else "")
        if name == "lxml.etree.XMLParser":
            return Val(cls=name, xxe=kw.get("resolve_entities", Val()).const is True)
        if name == "configparser.ConfigParser":
            return Val(cls=name, keys={})
        if name in ("io.StringIO", "io.BytesIO"):
            return merge([v.whole() for v in everything]).with_(cls=name)
        if name == "flask.make_response":
            return Val(cls="response")
        if SINKS.get(name, ("",))[0] in ("path", "probe", "ssrf"):
            return Val()                             # what a file or server answers isn't the caller's own text
        if name in KEEPS:
            return merge([v.whole() for v in everything])
        if me is not None and (me.taint or me.cls or not (name and self.known_module(name, f))):
            return self.method(n, meth, me, args, kw, f)
        # code we can't see: assume it passes its input through, and say we aren't sure
        w = merge([v.whole() for v in everything])
        guarded = re.search(r"(?i)safe|sanit|valid|resolve", name.rsplit(".", 1)[-1])
        return w.with_(sure=False, clean=w.clean | ({"path", "probe"} if guarded else frozenset()))

    def known_module(self, name: str, f: Frame) -> bool:
        head = name.split(".")[0]
        return head in {v.split(".")[0] for v in [*f.m.names.values(), *f.local.values()]}

    def method(self, n: ast.Call, meth: str, me: Val, args: list[Val], kw: dict[str, Val], f: Frame) -> Val:
        first = args[0] if args else Val()
        if me.cls == "configparser.ConfigParser" and me.keys is not None:
            key = tuple(a.const for a in args[:2])
            if meth == "set" and len(args) == 3 and U not in key:
                me.keys[key] = args[2]
                return Val()
            if meth == "get" and len(args) >= 2 and U not in key:
                return me.keys.get(key, Val())
        if meth == "setFeature" and len(args) == 2:
            if self.dotted(n.args[0], f.m, f.env, f.local).endswith("feature_external_ges"):
                me.xxe = args[1].const is True
            return Val()
        if me.cls in ("io.StringIO", "io.BytesIO"):
            if meth == "write":
                w = merge([me, first.whole()])
                me.taint, me.clean, me.sure = w.taint, w.clean, w.sure
                return Val()
            return Val(me.taint, me.clean, me.sure)
        if me.seq is not None:
            if meth == "append":
                me.seq.append(first)
                return Val()
            if meth == "extend":
                me.seq.extend(first.seq if first.seq is not None else [first.whole()])
                return Val()
            if meth == "insert" and len(args) == 2:
                me.seq.insert(first.const if isinstance(first.const, int) else 0, args[1])
                return Val()
            if meth == "pop":
                i = first.const if isinstance(first.const, int) else -1
                return me.seq.pop(i) if -len(me.seq) <= i < len(me.seq) else Val()
        if me.keys is not None:
            if meth in ("get", "pop", "setdefault"):
                got = self.item(me, first)
                return join(got, args[1]) if len(args) > 1 and first.const not in me.keys else got
            if meth == "update":
                if first.keys is not None:
                    me.keys.update(first.keys)
                me.keys.update(kw)
                return Val()
            if meth == "values":
                return Val(seq=list(me.keys.values()))
            if meth == "items":
                return Val(seq=[Val(seq=[Val(const=k) if k != "*" else Val(), v]) for k, v in me.keys.items()])
            if meth == "keys":
                return Val()
        if meth in BOOL_METHODS:
            if meth == "startswith" and isinstance(me.const, str) and isinstance(first.const, str):
                return Val(const=me.const.startswith(first.const))
            return Val()
        if me.cls == "pathlib.Path" and meth in PATH_METHODS:
            return Val()
        if meth in ("where", "filter", "filter_by", "values", "from_select") and not me.taint:     # these bind their values
            return Val(cls="query")
        if me.cls == "query":
            return Val(cls="query")
        inputs = [v.whole() for v in [*args, *kw.values()]]
        if isinstance(me.const, str) and all(a.const is not U for a in args) and meth in ("lower", "upper", "strip") and not args:  # noqa: E501
            return Val(const=getattr(me.const, meth)())
        if meth == "replace" and len(args) == 2:
            w = me.whole()
            gone = {"'": {"xpath"}, "<": {"html"}, "../": set(), "..": {"path", "probe"}, "/": {"path", "probe"}}
            return w.with_(clean=w.clean | frozenset(gone.get(first.const, ()) if isinstance(first.const, str) else ()))
        if meth in ("format", "join") and me.taint == {}:
            head = Val(const=me.const.split("{")[0]) if meth == "format" and isinstance(me.const, str) else Val(const="")
            return self.text([head, *inputs])
        if meth in ("resolve", "absolute", "expanduser", "joinpath", "with_suffix") and me.cls == "pathlib.Path":
            return self.text([me, *inputs]).with_(cls="pathlib.Path")
        if meth in STR_METHODS and me.taint:
            return me.whole().with_(const=U, cls="")
        w = merge([me.whole(), *inputs])
        return w.with_(sure=meth in STR_METHODS and w.sure)

    def check(self, n: ast.Call, name: str, meth: str, me: Val | None, args: list[Val], kw: dict[str, Val], f: Frame) -> None:  # noqa: E501
        def arg(i: int, names=()) -> Val:
            return args[i] if i < len(args) else next((kw[k] for k in names if k in kw), Val())
        # A containment check anywhere counts. It is often stored first and tested later, and the point of this tool is
        # to find code where nobody thought of it.
        near = [n.func.value] if meth in ("relative_to", "is_relative_to") else \
            n.args if name in ("os.path.commonpath", "os.path.commonprefix") else \
            [n.func.value] if meth == "startswith" and n.args and _const(n.args[0]) is U else []
        for x in near:
            for y in ast.walk(x):
                if isinstance(y, ast.Name) and y.id in f.env:
                    v = f.env[y.id]
                    f.env[y.id] = v.with_(clean=v.clean | {"path", "probe"})
        if name in SINKS and not (args and args[0].cls.startswith("io.")):
            kind, i, names = SINKS[name]
            self.sink(kind, arg(i, names).whole().with_(after_prefix=arg(i, names).after_prefix,
                                                        fixed_host=arg(i, names).fixed_host), n, f)
        if name.startswith("subprocess.") or name == "asyncio.create_subprocess_exec":
            cmd = arg(0, ("args",))
            if kw.get("shell", Val()).const is True:
                self.sink("cmd", cmd.whole(), n, f)
            elif cmd.seq:
                for flag, value in zip(cmd.seq, cmd.seq[1:], strict=False):
                    if flag.const in ("-c", "/c"):
                        self.sink("cmd", value.whole(), n, f)
                self.sink("cmd", cmd.seq[0].whole(), n, f)
        if name in ("yaml.load", "yaml.load_all"):
            loader = next((k.value for k in n.keywords if k.arg == "Loader"), n.args[1] if len(n.args) > 1 else None)
            if loader is not None and not ast.unparse(loader).endswith(("SafeLoader", "BaseLoader")):
                self.sink("pickle", arg(0).whole(), n, f)
        if name in XML_PARSE and any(v.xxe for v in [*args[1:], *kw.values()]):
            self.sink("xxe", arg(0).whole(), n, f)
        if name in ("flask.make_response", "flask.Response", "django.http.HttpResponse") and args:
            kind = next((kw[k].const for k in ("mimetype", "content_type") if k in kw), "text/html")
            body = args[0].seq[0] if args[0].seq else args[0]
            if isinstance(kind, str) and "html" in kind and body.keys is None and not body.cls:
                self.sink("html", body, n, f)
        if meth == "set_cookie":
            self.sink("random", arg(1, ("value",)).whole(), n, f)
            if kw.get("secure", Val()).const is False:
                names = [getattr(x, "name", "?") for x in f.stack]
                self.report("cookie", f.m, n.lineno, (f.m.path, n.lineno), True, names, ())
        if me is None:
            return
        if meth in METHOD_SINKS and args and not (name and self.known_module(name, f)):
            who = ast.unparse(n.func.value).split(".")[-1]
            if not (meth == "execute" and n.args and not isinstance(n.args[0], ast.JoinedStr | ast.BinOp)
                    and not re.search(r"(?i)(^|_)(db\d?|cur|cursor|con|conn|connection|session|engine|c|tx)(\(.*\))?$", who)):  # noqa: E501
                self.sink(METHOD_SINKS[meth], args[0].whole(), n, f)
        if meth == "set_password" and args:
            self.sink("random", args[0].whole(), n, f)
        if me.cls == "pathlib.Path":
            if meth in PATH_METHODS:
                self.sink("path", me, n, f)
            elif meth in ("exists", "is_file"):
                self.sink("probe", me, n, f)
        if meth == "save" and "request" in me.taint and args:           # an uploaded file kept under a chosen name
            self.sink("path", args[0].whole().with_(after_prefix=args[0].after_prefix), n, f)
        if meth == "parse" and me.xxe:
            self.sink("xxe", arg(0).whole(), n, f)
        if f.m.roots & {"ldap", "ldap3"}:
            spots = {"search": (0, 1), "search_s": (0, 2), "search_ext": (0, 2), "search_ext_s": (0, 2)}.get(meth, ())
            for i in spots:
                self.sink("ldap", arg(i, ("search_filter",) if i else ("search_base",)).whole(), n, f)


@dataclass
class Frame:
    m: Module
    env: dict[str, Val]
    local: dict[str, str]        # names imported inside the function
    depth: int
    stack: tuple
    result: Val | None
    html_route: bool = False
    jumps: list = field(default_factory=list)       # values at each break or continue

    def at(self, env: dict[str, Val]) -> Frame:
        return replace(self, env=env, local=self.local)

    def take(self, other: Frame) -> None:
        """Keep a return value seen on another branch."""
        if other.result is not None:
            self.result = other.result if self.result is None else join(self.result, other.result)


def _tainted(v: Val, depth: int = 0) -> bool:
    return bool(v.taint) or v.cls == "request" or depth < 6 and any(
        _tainted(x, depth + 1) for x in [*(v.keys or {}).values(), *(v.seq or ()), *(v.attrs or {}).values()])


def _reads_input(fn: ast.AST) -> bool:
    """Can this function pick up request data or a random value by itself?"""
    if not hasattr(fn, "_reads_input"):
        fn._reads_input = any(isinstance(n, ast.Name) and n.id in ("request", "random", "flask")
                              or isinstance(n, ast.Attribute) and n.attr in ("request", "set_cookie")
                              or isinstance(n, ast.arg) and n.arg == "request" for n in ast.walk(fn))
    return fn._reads_input


def _route(fn) -> tuple[str, str] | None:
    """(method, path) when the function is a web route."""
    for d in fn.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTES:
            path = _const(d.args[0]) if d.args else next((_const(k.value) for k in d.keywords if k.arg in ("path", "rule")), "")  # noqa: E501
            if isinstance(path, str) and (path.startswith("/") or path == "" and d.keywords):
                return d.func.attr, path
    return None


def _is_flask(route: tuple[str, str], m: Module) -> bool:
    return "flask" in m.roots and (route[0] == "route" or not m.roots & {"fastapi", "starlette"})


def _params(fn, m: Module) -> dict[str, Val]:
    """What a caller of this route controls."""
    route, a = _route(fn), fn.args
    names = [*a.posonlyargs, *a.args, *a.kwonlyargs]
    defaults = dict(zip([x.arg for x in [*a.posonlyargs, *a.args]][::-1], a.defaults[::-1], strict=False))
    defaults |= {x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d}
    env: dict[str, Val] = {}
    flask = route is not None and _is_flask(route, m)
    for x in names:
        kind = ast.unparse(x.annotation) if x.annotation else ""
        base = re.split(r"[\[|, ]", kind.removeprefix("Optional[").removeprefix("Annotated["))[0].split(".")[-1]
        given = ast.unparse(defaults[x.arg]) if x.arg in defaults else ""
        if base in ("Request", "HttpRequest", "WebSocket") or x.arg == "request":
            env[x.arg] = Val(cls="request")
        elif route is None or x.arg in ("self", "cls") or "Depends(" in kind + given or "Security(" in kind + given:
            env[x.arg] = Val()
        elif base in SAFE_TYPES or FRAMEWORK_TYPES.search(base) or f"<int:{x.arg}>" in route[1] or f"<uuid:{x.arg}>" in route[1]:  # noqa: E501
            env[x.arg] = Val()
        elif flask and "{" not in route[1] and "<" not in route[1]:
            env[x.arg] = Val()                          # filled in by some other decorator, not by the URL
        elif f"<{x.arg}>" in route[1] or f"{{{x.arg}}}" in route[1] or f"<string:{x.arg}>" in route[1]:
            env[x.arg] = Val({"request": (m.path, fn.lineno)}, frozenset({"path", "probe"}))   # never holds a slash
        else:
            env[x.arg] = Val({"request": (m.path, fn.lineno)})
    return env


def scan(root: Path, excluded: Callable[[str], bool] = lambda p: False) -> list[Finding]:
    project = Project(root, excluded)
    found: dict[tuple, Finding] = {}

    def report(kind: str, m: Module, line: int, source: tuple[str, int], sure: bool, stack: list[str], calls: tuple) -> None:
        rule, sev, cwe, message = RULES[kind]
        if not sure:
            sev = Severity(max(sev - 1, Severity.INFO))
        key = (rule, m.path, line)
        if key in found and found[key].severity >= sev:
            return
        text = m.lines[line - 1].strip()[:200] if line <= len(m.lines) else ""
        # the input, each call that carries it, then the dangerous call
        first = "Random value is made here" if kind == "random" else "Request data comes in here"
        steps = [(*source, first),
                 *((p, n, f"Passed into {name}()") for (p, n), name in zip(calls, stack[1:], strict=False)),
                 (m.path, line, "Used here")]
        if len(steps) > 1 and source == (m.path, line):
            steps = steps[1:]
        found[key] = Finding("flow", rule, sev, message, m.path, line, text, trace=[*stack, text],
                             extra={"cwe": f"CWE-{cwe}", "sure": sure,
                                    "steps": [{"path": p, "line": n, "label": t} for p, n, t in steps]})

    for m in project.modules:
        for fn in m.all_funcs:
            route = _route(fn)
            if route is None and not _reads_input(fn) and not any("Request" in ast.unparse(a.annotation)
                                                                  for a in fn.args.args if a.annotation):
                continue
            run = Run(project, report, bool(route) and not re.search(r"[<{]", route[1]))
            frame = Frame(m, _params(fn, m), {}, 0, (fn,), None, html_route=bool(route) and _is_flask(route, m))
            try:
                run.block(fn.body, frame)
            except (OutOfSteps, RecursionError):
                found[("flow-incomplete", m.path, fn.lineno)] = Finding(
                    "flow", "flow-incomplete", Severity.INFO, f"{fn.name} is too complex to follow fully.", m.path, fn.lineno,  # noqa: E501
                    f"def {fn.name}")
    return list(found.values())
