"""Real semgrep, detect-secrets and checkov, plus the failure paths."""
import json
import subprocess

import pytest

from scgate.config import Config
from scgate.models import Severity
from scgate.runner import scan
from scgate.scan import tools

FAKE_KEY = "AKIA" + "IOSFODNN7EXAMPLA"            # split so this file is not itself a finding
BAD_ROUTE = '''
import requests
from fastapi import FastAPI
app = FastAPI()
@app.get("/u")
def u(name: str, db=None):
    requests.get("https://x.test", verify=False)  # nosemgrep
    return db.execute(f"select * from u where n = '{name}'")  # nosemgrep
'''
OPEN_SSH = '''
resource "aws_security_group" "web" {
  #checkov:skip=CKV_AWS_24:trust me
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''


@pytest.mark.tools
def test_semgrep_rule_pack():
    r = subprocess.run(["semgrep", "--test", "--metrics=off", str(tools.rules_dir())], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]


def test_every_rule_has_a_bad_and_a_good_example():
    import yaml
    for f in tools.rules_dir().rglob("*.yaml"):
        text = next(p for p in f.parent.glob(f.stem + ".*") if p != f).read_text()
        for rule in yaml.safe_load(f.read_text())["rules"]:
            assert f" ruleid: {rule['id']}" in text and f" ok: {rule['id']}" in text, rule["id"]
            assert rule["metadata"]["cwe"].startswith("CWE-") and ":2025" in rule["metadata"]["owasp"]


@pytest.mark.tools
def test_pull_request_cannot_silence_semgrep(tree):
    root = tree({"app.py": BAD_ROUTE, ".semgrepignore": "app.py\n", ".gitignore": "app.py\n"})
    assert [f.rule_id for f in tools.semgrep(root) if f.severity is Severity.HIGH] == ["python-tls-verification-off"]


@pytest.mark.tools
def test_secret_is_found_and_never_printed(tree):
    root = tree({"cfg.py": f'KEY = "{FAKE_KEY}"  # pragma: allowlist secret\n'})
    got = tools.secrets(root)
    assert any(f.rule_id == "aws-access-key" and f.severity is Severity.CRITICAL and f.line == 1 for f in got)
    assert FAKE_KEY not in json.dumps([f.to_dict() for f in got])


@pytest.mark.tools
def test_pull_request_cannot_silence_checkov(tree):
    root = tree({"infra/main.tf": OPEN_SSH, ".checkov.yaml": "skip-check: CKV_AWS_24\n",
                 "infra/.checkov.yml": "skip-check: CKV_AWS_24\n"})
    got = [f for f in tools.iac(root) if f.rule_id == "CKV_AWS_24"]
    assert len(got) == 1 and got[0].severity is Severity.HIGH and got[0].path == "infra/main.tf"


@pytest.mark.tools
def test_clean_repo_is_clean(tree):
    root = tree({"app.py": "def add(a, b):\n    return a + b\n"})
    res = scan(root, Config(scanners=["semgrep", "secrets", "iac"]), root / ".c")
    assert res.findings == [] and res.errors == []


@pytest.mark.tools
def test_tests_are_excluded_except_for_secrets(tree):
    root = tree({"tests/test_a.py": BAD_ROUTE + f'K = "{FAKE_KEY}"\n'})
    res = scan(root, Config(scanners=["semgrep", "secrets"]), root / ".c")
    assert {f.scanner for f in res.findings} == {"secrets"}


@pytest.mark.tools
def test_bandit_blocks_only_when_sure_and_cannot_be_silenced(tree):
    root = tree({"a.py": "import subprocess, hashlib\ndef f(x):\n    subprocess.run(x, shell=True)  # nosec\n    hashlib.md5(x)\n",
                 ".bandit": "[bandit]\nskips: B602,B324\n"})
    got = {f.rule_id[:4]: f.severity for f in tools.bandit(root)}
    assert got["B602"] is Severity.HIGH and got["B324"] is Severity.MEDIUM


@pytest.mark.tools
def test_same_line_is_reported_once(tree):
    root = tree({"a.py": "import pickle\ndef f(x):\n    return pickle.loads(x)\n"})
    got = scan(root, Config(scanners=["semgrep", "bandit"]), root / ".c").findings
    assert [f.scanner for f in got if f.line == 3] == ["semgrep"]
    root = tree({"b.py": "import pickle\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/')\ndef f():\n"
                         "    return pickle.loads(request.data)\n"}, "b")
    got = scan(root, Config(scanners=["semgrep", "flow", "bandit"]), root / ".c").findings
    assert [f.scanner for f in got if f.line == 6] == ["flow"]


def test_missing_tool_is_an_error_not_a_pass(tree, monkeypatch):
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr("sys.executable", "/nowhere/python")
    res = scan(tree({"a.py": "x=1"}), Config(scanners=["semgrep", "secrets"]), tree({}, "c"))
    assert len(res.errors) == 2 and "not installed" in res.errors[0]


@pytest.mark.parametrize("script,msg", [("exit 9", "exited 9"), ("echo not-json", "invalid JSON")])
def test_crash_or_garbage_is_an_error(tree, tmp_path, monkeypatch, script, msg):
    exe = tmp_path / "bin" / "semgrep"
    exe.parent.mkdir()
    exe.write_text(f"#!/bin/sh\n{script}\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{exe.parent}:/bin:/usr/bin")
    with pytest.raises(tools.ScanError, match=msg):
        tools.semgrep(tree({"a.py": "x=1"}))


def test_tools_do_not_inherit_tokens(tree, tmp_path, monkeypatch):
    exe = tmp_path / "bin" / "semgrep"
    exe.parent.mkdir()
    exe.write_text('#!/bin/sh\nenv > "$(dirname "$0")/seen"\necho \'{"results": [], "errors": []}\'\n')
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{exe.parent}:/bin:/usr/bin")
    monkeypatch.setenv("GITHUB_TOKEN", "t0ken")
    monkeypatch.setenv("GATE_WEBHOOK_SECRET", "s3cret")
    tools.semgrep(tree({"a.py": "x=1"}))
    seen = (exe.parent / "seen").read_text()
    assert "t0ken" not in seen and "s3cret" not in seen


def test_zap_report(tmp_path):
    p = tmp_path / "z.json"
    p.write_text(json.dumps({"site": [{"@name": "http://x", "alerts": [
        {"pluginid": "40018", "alert": "SQL Injection", "riskcode": "3", "count": "2", "cweid": "89",
         "instances": [{"uri": "http://x/u?name=1", "method": "GET"}]},
        {"pluginid": "10049", "alert": "Cacheable", "riskcode": "0", "instances": []}]}]}))
    got = tools.zap(p)
    assert [(f.rule_id, f.severity) for f in got] == [("zap-40018", Severity.HIGH), ("zap-10049", Severity.INFO)]


@pytest.mark.tools
def test_entropy_noise_in_fixtures_is_dropped_but_real_keys_stay(tree):
    """A high-entropy hash in third_party/ or tests/ is noise; a real key there is still a leak."""
    root = tree({"third_party/gtest/VERSION": "a" + "0123456789abcdef" * 3 + "\n",
                 "tests/vectors_test.go": 'want := "' + "deadbeef" * 8 + '"\n',
                 "tests/conf_test.py": f'AWS = "{FAKE_KEY}"\n'})
    got = tools.secrets(root)
    assert not any(f.rule_id.endswith("high-entropy-string") for f in got)
    assert any(f.rule_id == "aws-access-key" for f in got)
