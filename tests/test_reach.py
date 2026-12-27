"""Each test is one Python feature: an app, a tiny library, a target, and the verdict that must come out."""
import textwrap

import pytest

from scgate.models import Reach
from scgate.reach.callgraph import SourceIndex
from scgate.reach.engine import Engine

LIB = {
    "lib/__init__.py": "from .core import bad, good, wrapper, Client, make\nfrom . import registry\n",
    "lib/core.py": """
        def bad(): pass
        def good(): pass
        def wrapper(): return bad()
        class Base:
            def run(self): return self.step()
            def step(self): pass
            def inherited(self): bad()
        class Client(Base):
            def __init__(self): self.helper = Helper()
            def danger(self): pass
            def step(self): bad()
            def uses_helper(self): self.helper.deep()
            @property
            def prop(self): return bad()
        class Helper:
            def deep(self): bad()
        class Unused:
            def lonely(self): pass
        def make() -> Client: return Client()
        def make2():
            c = Client()
            return c
        """,
    "lib/registry.py": """
        from .core import bad
        import re
        PATTERN = re.compile("x")
        TABLE = {"bad": bad}
        def lookup(n): return TABLE[n]()
        def match(s): return PATTERN.match(s)
        """,
    "lib/script.py": """
        from .core import bad
        if __name__ == "__main__":
            bad()
        """,
    "lib/star.py": "from .core import *\n",
    "lib/lazy.py": "def go():\n    from .core import bad\n    bad()\n",
}


@pytest.fixture
def judge(tree):
    def run(app, targets, lib=None, barriers=frozenset(), **files):
        root = tree({"app.py": app, **files}, "app")
        site = tree({**LIB, **(lib or {})}, "site")
        return Engine(SourceIndex(root, site)).judge(targets, "test", barriers)
    return run


BAD = {"lib/core.py": ["bad"]}
CASES = {
    "direct call": ("import lib\nlib.bad()", BAD, "reachable"),
    "from import with alias": ("from lib import bad as b\nb()", BAD, "reachable"),
    "submodule path": ("import lib.core\nlib.core.bad()", BAD, "reachable"),
    "star re-export": ("from lib.star import bad\nbad()", BAD, "reachable"),
    "through a wrapper": ("import lib\ndef f(): lib.wrapper()", BAD, "reachable"),
    "function-level import": ("from lib import lazy\nlazy.go()", BAD, "reachable"),
    "passed as a callback": ("import lib\nlist(map(lib.bad, []))", BAD, "reachable"),
    "used as a decorator": ("import lib\n@lib.bad\ndef f(): pass", BAD, "reachable"),
    "inside a lambda": ("import lib\nf = lambda: lib.bad()", BAD, "reachable"),
    "inside async code": ("import lib\nasync def f():\n    await lib.bad()", BAD, "reachable"),
    "getattr with a constant": ("import lib\ngetattr(lib, 'bad')()", BAD, "reachable"),
    "import_module with a constant": ("import importlib\nimportlib.import_module('lib.core').bad()", BAD, "reachable"),
    "try/except import": ("try:\n    import fast as lib\nexcept ImportError:\n    import lib\nlib.bad()", BAD, "reachable"),
    "method on a local": ("import lib\ndef f():\n    c = lib.Client()\n    c.danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "method on a global": ("import lib\nc = lib.Client()\ndef f(): c.danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "method on a with target": ("import lib\ndef f():\n    with lib.Client() as c: c.danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "method on an annotated argument": ("import lib\ndef f(c: lib.Client): c.danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "optional annotation": ("import lib\ndef f(c: 'lib.Client | None'): c.danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "factory with return type": ("import lib\nlib.make().danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "factory without return type": ("from lib import core\ncore.make2().danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "inherited method": ("import lib\nlib.Client().inherited()", BAD, "reachable"),
    "attribute set in init": ("import lib\nlib.Client().uses_helper()", BAD, "reachable"),
    "property read": ("import lib\ndef f(c: lib.Client): return c.prop", BAD, "reachable"),
    "subclass in the app": ("import lib\nclass M(lib.Client):\n    def go(self): super().danger()", {"lib/core.py": ["Client.danger"]}, "reachable"),
    "module constant": ("from lib import registry\nregistry.match('a')", {"lib/registry.py": ["PATTERN"]}, "reachable"),
    "any import runs the module": ("import lib", {"lib/core.py": ["*"]}, "reachable"),
    # can't be proved either way
    "override called by the base class": ("import lib\nlib.Client().run()", {"lib/core.py": ["Client.step"]}, "possible"),
    "untyped argument": ("import lib\nlib.Client()\ndef f(c): c.danger()", {"lib/core.py": ["Client.danger"]}, "possible"),
    "library lookup table": ("from lib import registry\nregistry.lookup('bad')", BAD, "possible"),
    "getattr on a module with a variable": ("from lib import core\ndef f(n): getattr(core, n)()", {"lib/core.py": ["make2"]}, "possible"),
    "getattr on an instance with a variable": ("import lib\ndef f(n): getattr(lib.Client(), n)()", {"lib/core.py": ["Client.danger"]}, "possible"),
    "class named in a settings string": ("MIDDLEWARE = ['lib.core.Client']", {"lib/core.py": ["Client.danger"]}, "possible"),
    "class named in a settings string is created": ("MIDDLEWARE = ['lib.core.Client']", {"lib/core.py": ["Client.__init__"]}, "reachable"),
    "function named in a string": ("HOOK = 'lib.core:bad'", BAD, "reachable"),
    # must be quiet
    "ordinary text with a dot": ("HOOK = 'see lib.core.bad'", BAD, "not_reachable"),
    "imported but unused": ("import lib\nlib.good()", {"lib/core.py": ["Unused.lonely"]}, "not_reachable"),
    "other method of a used class": ("import lib\nlib.Client().inherited()", {"lib/core.py": ["Client.danger"]}, "not_reachable"),
    "class never created": ("import lib\ndef f(c): c.lonely()", {"lib/core.py": ["Unused.lonely"]}, "not_reachable"),
    "same name on a builtin": ("import lib\nlib.Client()\ns = 'x'\ndef f(): 'x'.danger()", {"lib/core.py": ["Client.danger"]}, "not_reachable"),
    "local name hides the import": ("from lib import core\ndef f(core): core.make2", {"lib/core.py": ["make2"]}, "not_reachable"),
    "library main block": ("import lib.script", {"lib/core.py": ["Helper.deep"]}, "not_reachable"),
    "package not imported": ("print(1)", BAD, "not_reachable"),
}


@pytest.mark.parametrize("name", CASES)
def test_python_feature(judge, name):
    app, targets, want = CASES[name]
    v = judge(app, targets)
    assert v.reach.value == want, v.trace


def test_server_that_runs_the_app_is_an_entry_point(judge):
    """uvicorn is never imported by the app, yet its HTTP parser sees every request."""
    lib = {"uvicorn/__init__.py": "", "uvicorn/protocols/__init__.py": "",
           "uvicorn/protocols/h11_impl.py": "import h11\nclass P:\n    def data_received(self): h11.parse()\n",
           "h11/__init__.py": "def parse(): pass\n"}
    assert judge("x = 1", {"h11/__init__.py": ["parse"]}, lib=lib).reach is Reach.REACHABLE


def test_django_app_named_in_settings_is_loaded_whole(judge):
    lib = {"dj/__init__.py": "", "dj/admin/__init__.py": "", "dj/admin/apps.py": "", "dj/admin/views/__init__.py": "",
           "dj/admin/views/main.py": "def changelist(): pass\n", "dj/other/__init__.py": "def f(): pass\n"}
    app = "INSTALLED_APPS = ['dj.admin']"
    assert judge(app, {"dj/admin/views/main.py": ["changelist"]}, lib=lib).reach is Reach.POSSIBLE
    assert judge(app, {"dj/other/__init__.py": ["f"]}, lib=lib).reach is Reach.NOT_REACHABLE


VISITOR = {"v/__init__.py": """
    class Visitor:
        def visit(self, node): return getattr(self, {expr})(node)
    class Compiler(Visitor):
        def visit_For(self, node): pass
        def other(self): pass
    """}


@pytest.mark.parametrize("expr", ["f'visit_{node}'", "'visit_' + node", "'visit_%s' % node"])
def test_visitor_methods_picked_by_computed_name(judge, expr):
    """Real case: Jinja2's compiler finds visit_FromImport this way."""
    lib = {"v/__init__.py": VISITOR["v/__init__.py"].replace("{expr}", expr)}
    app = "import v\nv.Compiler().visit('For')"
    assert judge(app, {"v/__init__.py": ["Compiler.visit_For"]}, lib=lib).reach is Reach.POSSIBLE
    assert judge(app, {"v/__init__.py": ["Compiler.other"]}, lib=lib).reach is Reach.NOT_REACHABLE


def test_library_that_loads_its_own_modules_by_name(judge):
    """Real case: dnspython picks record types with import_module."""
    lib = {"d/__init__.py": "import importlib\ndef get(n): return importlib.import_module('d.types.' + n)\n",
           "d/types/__init__.py": "", "d/types/wks.py": "def parse(): pass\n"}
    v = judge("import d\nd.get('wks')", {"d/types/wks.py": ["parse"]}, lib=lib)
    assert v.reach is Reach.UNKNOWN and "computed name" in v.reason
    assert judge("import d", {"d/types/wks.py": ["parse"]}, lib=lib).reach is Reach.NOT_REACHABLE


def test_deeply_nested_code_is_never_called_safe(judge):
    lib = {"deep.py": "X = " + "+".join(["1"] * 9000) + "\ndef f(): pass\n"}
    v = judge("import deep", {"deep.py": ["f"]}, lib=lib)
    assert v.reach in (Reach.NOT_REACHABLE, Reach.UNKNOWN)      # finishes, whichever way


def test_untyped_calls_do_not_multiply_links(tree):
    """300 callers x 300 methods was 90,000 links and ran out of memory on a real project."""
    lib = {"m.py": "\n".join(f"class C{i}:\n    def go(self): pass" for i in range(300))}
    app = "import m\n" + "\n".join(f"m.C{i}()\ndef f{i}(x): x.go()" for i in range(300))
    e = Engine(SourceIndex(tree({"app.py": app}, "app"), tree(lib, "site")))
    assert sum(len(v) for v in e.graph.edges.values()) < 5000
    v = e.judge({"m.py": ["C7.go"]}, "t")
    assert v.reach is Reach.POSSIBLE and v.trace[-1].startswith("app:f") and "-> m:C7.go (dispatch)" in v.trace[-1]


def test_oversized_graph_is_never_called_safe(tree, monkeypatch):
    monkeypatch.setattr("scgate.reach.callgraph.MAX_NODES", 5)
    e = Engine(SourceIndex(tree({"app.py": "import lib\n"}, "app"), tree(LIB, "site")))
    assert e.judge({"lib/core.py": ["Unused.lonely"]}, "t").reach is Reach.UNKNOWN


def test_fix_that_touched_c_code_is_never_called_safe(judge):
    """Real case: a Pillow fix changed C files and one Python function."""
    v = judge("import lib", {"lib/core.py": ["Unused.lonely"], "(native code)": ["src/enc.c"]})
    assert v.reach is Reach.UNKNOWN and "compiled" in v.reason
    assert judge("import lib\nlib.bad()", {**BAD, "(native code)": ["src/enc.c"]}).reach is Reach.REACHABLE


def test_source_budget_is_never_called_safe(tree, monkeypatch):
    """Real case: two large projects ran out of memory while their dependencies were parsed."""
    monkeypatch.setattr("scgate.reach.callgraph.MAX_SOURCE", 400)
    e = Engine(SourceIndex(tree({"app.py": "import lib\n"}, "app"), tree(LIB, "site")))
    assert e.ix.skipped and e.judge({"lib/registry.py": ["lookup"]}, "t").reach is Reach.UNKNOWN


def test_trace_names_each_step_with_a_location(judge):
    v = judge("import lib\ndef handler():\n    lib.wrapper()", BAD)
    assert v.trace == ["app:handler -> lib.core:wrapper  [app.py:3]", "lib.core:wrapper -> lib.core:bad  [lib/core.py:4]"]


def test_no_symbol_data_is_unknown(judge):
    assert judge("import lib", {}).reach is Reach.UNKNOWN


def test_missing_symbol_is_unknown_not_safe(judge):
    assert judge("import lib", {"lib/core.py": ["renamed"]}).reach is Reach.UNKNOWN
    assert judge("import lib", {"gone/away.py": ["f"]}).reach is Reach.UNKNOWN


def test_dynamic_code_in_the_app_blocks_a_safe_verdict(judge):
    v = judge("import lib, sys\n__import__(sys.argv[1])", {"lib/core.py": ["Unused.lonely"]})
    assert v.reach is Reach.UNKNOWN and "dynamic" in v.reason


def test_safe_wrapper_stops_the_path(judge):
    assert judge("import lib\nlib.wrapper()", BAD, barriers={"lib.core:wrapper"}).reach is not Reach.REACHABLE
    assert judge("import lib\nlib.wrapper()\nlib.bad()", BAD, barriers={"lib.core:wrapper"}).reach is Reach.REACHABLE


def test_src_prefix_maps_to_installed_module(judge):
    assert judge("import lib\nlib.bad()", {"src/lib/core.py": ["bad"]}).reach is Reach.REACHABLE


def test_app_module_with_the_same_name_is_not_the_target(judge):
    """A first-party core.py must never satisfy a lookup for the library's core.py."""
    v = judge("print(1)", {"core.py": ["bad"]}, **{"core.py": "def bad(): pass\nbad()\n"})
    assert v.reach is Reach.UNKNOWN


def test_broken_file_does_not_stop_the_scan(judge):
    assert judge("import lib\nlib.bad()", BAD, **{"broken.py": "def (:\n"}).reach is Reach.REACHABLE


def test_import_cycle_ends(judge):
    lib = {"lib/a.py": "from .b import f\ndef g(): f()\n", "lib/b.py": "from .a import g\ndef f(): g()\n"}
    assert judge("from lib import a\na.g()", {"lib/b.py": ["f"]}, lib=lib).reach is Reach.REACHABLE


def test_tests_folder_is_not_an_entry_point(tree):
    root = tree({"app.py": "x = 1\n", "tests/test_x.py": "import lib\nlib.bad()\n"}, "app")
    ix = SourceIndex(root, tree(LIB, "site"), exclude=lambda p: p.startswith("tests/"))
    assert Engine(ix).judge(BAD, "t").reach is Reach.NOT_REACHABLE


def test_analysis_never_runs_the_code(tree, tmp_path):
    flag = tmp_path / "ran"
    root = tree({"app.py": f"import lib\nopen({str(flag)!r}, 'w')\n"}, "app")
    Engine(SourceIndex(root, tree(LIB, "site")))
    assert not flag.exists()


@pytest.mark.xfail(strict=True, reason="known false alarm: arguments are not tracked")
def test_safe_argument_is_understood(judge):
    lib = {"yamlish.py": textwrap.dedent("class Safe: pass\ndef load(s, Loader=None): pass\n")}
    v = judge("import yamlish\nyamlish.load('x', Loader=yamlish.Safe)", {"yamlish.py": ["load"]}, lib=lib)
    assert v.reach is Reach.NOT_REACHABLE


@pytest.mark.xfail(strict=True, reason="known miss: getattr on an unknown object with a computed name")
def test_getattr_on_unknown_object(judge):
    v = judge("import lib\nc = [lib.Client()]\ndef f(o, n): getattr(o, n)()", {"lib/core.py": ["Client.danger"]})
    assert v.reach is not Reach.NOT_REACHABLE
