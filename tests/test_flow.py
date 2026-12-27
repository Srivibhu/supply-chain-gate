import re
import textwrap
from pathlib import Path

import pytest

from scgate.models import Severity
from scgate.scan import flow

FIXTURES = Path(__file__).parent / "fixtures" / "flow"
HEAD = "import os, random, secrets, subprocess, flask\nfrom flask import request\nfrom pathlib import Path\napp = flask.Flask(__name__)\n"


def run(tmp_path, body, extra=None):
    (tmp_path / "app.py").write_text(HEAD + textwrap.dedent(body))
    for name, text in (extra or {}).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(textwrap.dedent(text))
    return {f.rule_id for f in flow.scan(tmp_path)}


def route(lines):
    return "@app.route('/x', methods=['POST'])\ndef x():\n    v = request.form.get('v')\n" + textwrap.indent(textwrap.dedent(lines), "    ")


@pytest.mark.parametrize("name", ["access.py", "injection.py"])
def test_annotated_lines(tmp_path, name):
    src = (FIXTURES / name).read_text()
    (tmp_path / name).write_text(src)
    found = {(f.rule_id, f.line) for f in flow.scan(tmp_path)}
    for i, line in enumerate(src.splitlines(), 1):
        if m := re.search(r"# (ruleid|ok): (\S+)", line):
            assert ((m[2], i + 1) in found) == (m[1] == "ruleid"), f"{name}:{i + 1}"


BAD = {
    "list": ("a = []\na.append(v)\nos.system(a[0])", "flow-command-injection"),
    "dict": ("d = {'a': 1}\nd['b'] = v\nos.system(d['b'])", "flow-command-injection"),
    "loop with break": ("p = ''\nfor k in request.form.keys():\n    p = k\n    break\nos.system(p)", "flow-command-injection"),
    "shell -c": ("subprocess.run(['sh', '-c', f'echo {v}'])", "flow-command-injection"),
    "upload name": ("f = request.files['f']\nf.save('up/' + f.filename)", "flow-path-traversal"),
    "pathlib": ("return (Path('up') / v).read_text()", "flow-path-traversal"),
    "except": ("try:\n    q = v\nexcept Exception:\n    q = ''\nopen(q)", "flow-path-traversal"),
    "sql": ("db.execute(f'select {v}')", "flow-sql-injection"),
    "html": ("return f'<b>{v}</b>'", "flow-reflected-html"),
    "random token": ("token = ''.join(random.choice('ab') for _ in range(9))", "flow-predictable-secret"),
    "redirect": ("return flask.redirect(v)", "flow-open-redirect"),
}
GOOD = {
    "other dict key": "d = {'a': 'x'}\nd['b'] = v\nos.system(d['a'])",
    "other list item": "a = ['x', v]\nos.system(a[0])",
    "dead branch": "c = 'ls'\nif 1 > 2:\n    c = v\nos.system(c)",
    "allow list": "if v not in ('a', 'b'):\n    return ''\nos.system(v)",
    "checked folder": "p = (Path('up') / v).resolve()\nif not p.is_relative_to(ROOT):\n    return ''\nreturn p.read_text()",
    "secure filename": "from werkzeug.utils import secure_filename\nf = request.files['f']\nf.save('up/' + secure_filename(f.filename))",
    "number": "os.system('kill ' + str(int(v)))",
    "bound sql": "db.execute('select ?', (v,))",
    "json": "return flask.jsonify(v=v)",
    "secrets": "token = secrets.token_hex()",
    "system random": "token = random.SystemRandom().random()",
    "fixed host": "import requests\nrequests.get(f'https://api.example.com/u/{v}')",
    "relative redirect": "return flask.redirect('/user/' + v)",
}


@pytest.mark.parametrize("name", BAD)
def test_finds(tmp_path, name):
    body, rule = BAD[name]
    assert rule in run(tmp_path, route(body))


@pytest.mark.parametrize("name", GOOD)
def test_stays_quiet(tmp_path, name):
    assert run(tmp_path, route(GOOD[name])) <= {"flow-session-value"}


def test_follows_calls_into_other_files_and_classes(tmp_path):
    files = {"lib/shell.py": "import os\nclass Runner:\n    def __init__(self, cmd):\n        self.cmd = cmd\n"
                             "    def go(self):\n        os.system(self.cmd)\n    def safe(self):\n        os.system('ls')\n"}
    assert run(tmp_path, "from lib.shell import Runner\n" + route("Runner(v).go()"), files) == {"flow-command-injection"}
    assert run(tmp_path, "from lib.shell import Runner\n" + route("Runner(v).safe()"), files) == set()


def test_unseen_code_lowers_the_severity(tmp_path):
    (tmp_path / "app.py").write_text(HEAD + "import other\n" + route("os.system(other.build(v))"))
    assert [f.severity for f in flow.scan(tmp_path)] == [Severity.MEDIUM]


def test_running_out_of_steps_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(flow, "MAX_STEPS", 5)
    assert run(tmp_path, route("os.system(v)")) == {"flow-incomplete"}
