import json
import re
import threading
import urllib.error
import urllib.request

import pytest

from scgate import guide, remote, report
from scgate.cli import main
from scgate.gate import Decision
from scgate.models import Finding, Severity
from scgate.scan import flow, tools
from scgate.web import page, serve


def f(path="app.py", line=2, scanner="flow", rule="flow-path-traversal", **extra):
    return Finding(scanner, rule, Severity.HIGH, "msg", path, line, "code", extra=extra)


def read(html):
    return json.loads(re.search(r'id="data">(.*?)</script>', html, re.S)[1])


def test_code_from_the_repo_cannot_become_part_of_the_page(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\ny = '</script><script>alert(1)</script> %%JS%%'\n")
    html = page.html(Decision(blocking=[f()]), root=tmp_path, repo="a/b")
    assert html.count("<script>") == 1 and "alert(1)</script>" not in html
    assert "</script><script>alert(1)" in read(html)["files"]["app.py"][0][1][1]


def test_page_loads_nothing_and_only_runs_its_own_script(tmp_path):
    html = page.html(Decision())
    assert "default-src 'none'" in html and "unsafe-inline" not in html and not re.search(r'(src|href)="http', html)
    assert "%%" not in html


def test_a_link_out_of_the_repo_is_not_read(tmp_path):
    (tmp_path / "secret.txt").write_text("private")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").symlink_to(tmp_path / "secret.txt")
    assert page.code(repo, [f(), f("../secret.txt")]) == {}


def test_credentials_are_hidden_in_the_code_view(tmp_path):
    (tmp_path / "a.py").write_text("ok = 1\nPASSWORD = 'hunter22'\nkey = 'ghp_" + "a" * 36 + "'\n"
                                   "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\nend = 1\n")
    lines = page.code(tmp_path, [f("a.py", 2, "secrets", "secret-keyword")])["a.py"][0][1]
    assert [x == page.HIDDEN for x in lines] == [False, True, True, True, True, True, False, False]


def test_yaml_neighbours_of_a_credential_are_hidden(tmp_path):
    (tmp_path / "a.yml").write_text("a: 1\nrun: |\n  x\n  TOKEN=abc\nb: 2\n")
    lines = page.code(tmp_path, [f("a.yml", 3, "secrets", "secret-keyword")])["a.yml"][0][1]
    assert [x == page.HIDDEN for x in lines] == [False, True, True, True, False, False]


def test_long_files_are_cut_and_overlapping_parts_joined(tmp_path):
    (tmp_path / "a.py").write_text("\n".join(f"l{i}" for i in range(1, 4001)))
    parts = page.code(tmp_path, [f("a.py", 100), f("a.py", 110), f("a.py", 3999)])["a.py"]
    assert [(p[0], len(p[1])) for p in parts] == [(88, 35), (3987, 14)]
    assert parts[0][1][0] == "l88" and parts[1][1][-1] == "l4000"


def test_statuses_and_fixed_findings():
    old = f("gone.py")
    d = page.data(Decision(blocking=[f()], existing=[f("b.py")]), base=[old, f("b.py")])
    assert {x["path"]: x["state"] for x in d["items"]} == {"app.py": "blocking", "b.py": "existing", "gone.py": "fixed"}


def test_link_must_be_a_github_repo():
    assert page.data(Decision(), link="javascript:alert(1)")["link"] == ""
    assert page.data(Decision(), link="https://github.com/a/b")["link"] == "https://github.com/a/b"


@pytest.mark.parametrize(("have", "fixed", "want"), [
    ("7.3.6", ["6.4.6", "8.1.7", "7.3.8"], "7.3.8"), ("8.21.3", ["5.2.8", "7.5.14"], ""), ("1.0", ["3.0", "2.0"], "2.0")])
def test_upgrade(have, fixed, want):
    assert page.upgrade(have, fixed) == want


def test_every_flow_rule_has_help():
    assert all(guide.SAME.get(r[2], r[2]) in guide.GUIDE for r in flow.RULES.values())


def test_path_through_two_files_reaches_sarif(tmp_path):
    (tmp_path / "lib.py").write_text("import os\ndef go(x):\n    os.system(x)\n")
    (tmp_path / "app.py").write_text("from flask import Flask, request\nfrom lib import go\napp = Flask(__name__)\n"
                                     "@app.route('/')\ndef x():\n    v = request.args['v']\n    go(v)\n")
    found = [x for x in flow.scan(tmp_path) if x.rule_id == "flow-command-injection"]
    assert [(s["path"], s["line"]) for s in found[0].extra["steps"]] == [("app.py", 6), ("app.py", 7), ("lib.py", 3)]
    run = report.sarif(found)["runs"][0]
    assert len(run["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]) == 3
    assert "external/cwe/cwe-078" in run["tool"]["driver"]["rules"][0]["properties"]["tags"]
    assert "Fix" in run["tool"]["driver"]["rules"][0]["help"]["markdown"]


@pytest.mark.parametrize(("path", "line", "label"), [
    ("src/i18n/de.json", '"token": "Zugang"', True), ("web/e2e/a.spec.ts", "password: 'Abc-1234'", True),
    ("app.py", 'password_reset = "password_reset"', True), ("app.py", 'secret_help = "Paste the secret here"', True),
    ("app.py", 'password = "Winter2024!"', False), ("app.py", "password = 'changeme'", False), ("app.py", "password = x", False)])
def test_labels_are_told_from_passwords(path, line, label):
    assert tools._just_a_label(path, line) is label


@pytest.mark.parametrize("link", ["https://github.com/a/b", "github.com/a/b.git", "http://www.github.com/a/b/tree/main?x=1"])
def test_good_links(link):
    assert remote.parse(link) == "a/b"


@pytest.mark.parametrize("link", ["", "https://evil.test/a/b", "https://github.com/a", "https://github.com.evil.test/a/b",
                                  "https://github.com/-x/b", "file:///etc", "https://github.com/a/..", "https://github.com/a/b;id"])
def test_bad_links(link):
    with pytest.raises(remote.BadLink):
        remote.parse(link)


@pytest.fixture
def site(tmp_path):
    server = serve.make(0, tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def ask(url, body=None, **headers):
    req = urllib.request.Request(url, body and json.dumps(body).encode(), {"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_other_websites_cannot_use_the_local_page(site):
    assert ask(site)[0] == 200
    assert ask(site, Host="evil.test")[0] == 403
    assert ask(site + "/api/scan", {"link": "https://github.com/a/b"}, Origin="https://evil.test")[0] == 403
    assert ask(site + "/report/../../etc/passwd")[0] == 404


def test_paste_a_link(site, monkeypatch):
    def clone(name, dest):
        dest.mkdir(parents=True)
        (dest / ".scgate.yml").write_text("scanners: []")         # must be ignored
        (dest / "app.py").write_text("import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                                     "@app.route('/')\ndef x():\n    os.system(request.args['v'])\n")
        return "c" * 40
    monkeypatch.setattr(remote, "clone", clone)
    monkeypatch.setattr(serve, "Config", lambda: serve_config(["flow"]))
    assert ask(site + "/api/scan", {"link": "https://example.com/a/b"})[0] == 400
    status, body = ask(site + "/api/scan", {"link": "https://github.com/a/b"})
    job = json.loads(body)
    assert status == 202
    for _ in range(200):
        job = json.loads(ask(f"{site}/api/scan/{job['id']}")[1])
        if job["done"]:
            break
        threading.Event().wait(0.05)
    assert job["done"] and not job["error"]
    data = read(ask(f"{site}/report/{job['id']}")[1])
    assert data["items"][0]["rule"] == "flow-command-injection" and data["scanners"] == {"flow": 1}
    assert json.loads(ask(site + "/api/past")[1])[0]["block"] == 1


def serve_config(scanners):
    from scgate.config import Config
    return Config(scanners=scanners)


def test_report_command(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / ".scgate.yml").write_text("scanners: [flow]")
    (repo / "app.py").write_text("x = 1\n")
    out = tmp_path / "o.html"
    assert main(["report", str(repo), "-o", str(out), "--cache", str(tmp_path / "c")]) == 0
    assert read(out.read_text())["scanners"] == {"flow": 0}
    assert main(["report", "not a link", "-o", str(out)]) == 2
