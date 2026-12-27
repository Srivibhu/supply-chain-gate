"""The GitHub App, against a fake GitHub that records every request."""
import hashlib
import hmac
import json
import subprocess
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from scgate.app.github import GitHub, clone_auth
from scgate.app.server import checkout, create_app, process, verify
from scgate.models import Finding, Severity
from scgate.report import MARKER
from scgate.runner import ScanResult

SECRET = "0123456789abcdef0123456789abcdef"
KEY = rsa.generate_private_key(65537, 2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
HEAD, BASE = "a" * 40, "b" * 40


def event(action="opened", **pr):
    return {"action": action, "installation": {"id": 5}, "repository": {"full_name": "o/r", "id": 77},
            "pull_request": {"number": 3, "draft": False, "head": {"sha": HEAD}, "base": {"sha": BASE}, **pr}}


class FakeGitHub:
    def __init__(self, comments=()):
        self.calls, self.comments = [], list(comments)
        self.gh = GitHub("123", PEM, httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(self.reply)))

    def reply(self, req):
        body = json.loads(req.content) if req.content else None
        self.calls.append((req.method, req.url.path, body, dict(req.headers)))
        if req.url.path.endswith("access_tokens"):
            return httpx.Response(201, json={"token": "ghs_x"})
        if req.method == "GET":
            page = int(req.url.params["page"])
            return httpx.Response(200, json=self.comments[(page - 1) * 100:page * 100])
        return httpx.Response(200, json={"id": 9})

    def bodies(self, method, part):
        return [b for m, p, b, _ in self.calls if m == method and part in p]


def bad(i=1, sev=Severity.HIGH):
    return Finding("semgrep", "r", sev, "m", f"f{i}.py", 1, f"s{i}")


def run(fake, head, base=(), config="", errors=(), tmp=None):
    def fetch(repo, sha, token, dest):
        dest.mkdir()
        if sha == BASE and config:
            (dest / ".scgate.yml").write_text(config)
        if sha == HEAD:
            (dest / ".scgate.yml").write_text("scanners: []\nblock_severity: critical\n")   # attacker's config

    def scanner(root, cfg, cache, db):
        return ScanResult(list(head if root.name == "head" else base), list(errors))
    return process(fake.gh, event(), "my-gate", tmp, None, fetch, scanner)


def sign(body):
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def test_github_documented_signature_vector():
    """The example GitHub publishes for testing an implementation."""
    assert verify("It's a Secret to Everybody", b"Hello, World!",
                  "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")


@pytest.mark.parametrize("header", [None, "", "sha256=", "sha1=abc", "sha256=" + "0" * 64, "sha256=\u00e9"])
def test_bad_signatures(header):
    assert not verify(SECRET, b"x", header)


@pytest.fixture
def web():
    got = []
    return TestClient(create_app(SECRET, got.append)), got


def send(client, payload, delivery="d1", kind="pull_request", signature=None):
    body = json.dumps(payload).encode()
    return client.post("/webhook", content=body, headers={
        "x-hub-signature-256": signature or sign(body), "x-github-event": kind, "x-github-delivery": delivery})


def settle(got, n):
    for _ in range(100):
        if len(got) >= n:
            break
        time.sleep(.01)
    time.sleep(.03)
    return len(got)


def test_signed_event_is_queued_once(web):
    client, got = web
    assert send(client, event()).status_code == 202
    assert send(client, event()).json()["status"] == "duplicate"
    assert settle(got, 1) == 1


def test_unsigned_event_is_refused(web):
    client, got = web
    assert send(client, event(), signature="sha256=" + "0" * 64).status_code == 401 and settle(got, 0) == 0


@pytest.mark.parametrize("payload,kind", [(event("closed"), "pull_request"), (event(draft=True), "pull_request"), ({}, "push")])
def test_uninteresting_events(web, payload, kind):
    client, got = web
    assert send(client, payload, kind=kind).json()["status"] == "ignored" and settle(got, 0) == 0


def test_malformed_and_oversized(web):
    client, _ = web
    assert send(client, {"action": "opened"}).status_code == 400
    assert send(client, []).status_code == 400
    assert client.post("/webhook", content=b"x" * (5 * 1024 * 1024 + 1)).status_code == 413


def test_weak_secret_is_refused():
    with pytest.raises(ValueError):
        create_app("short", print)


def test_jwt_claims():
    tok = FakeGitHub().gh.app_jwt(1_800_000_000)
    c = jwt.decode(tok, KEY.public_key(), algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert c == {"iat": 1_799_999_940, "exp": 1_800_000_540, "iss": "123"}


def test_token_is_limited_to_one_repo(tmp_path):
    fake = FakeGitHub()
    run(fake, [], tmp=tmp_path)
    assert fake.bodies("POST", "access_tokens")[0]["repository_ids"] == [77]


def test_blocked_pull_request(tmp_path):
    fake = FakeGitHub()
    assert run(fake, [bad()], tmp=tmp_path) == "failure"
    done = fake.bodies("PATCH", "check-runs")[-1]
    assert done["conclusion"] == "failure" and done["output"]["annotations"][0]["path"] == "f1.py"
    assert fake.bodies("POST", "issues/3/comments")[0]["body"].startswith(MARKER)


def test_clean_pull_request(tmp_path):
    fake = FakeGitHub()
    assert run(fake, [bad()], [bad()], tmp=tmp_path) == "success"
    assert fake.bodies("PATCH", "check-runs")[-1]["conclusion"] == "success"


def test_policy_comes_from_base_not_from_the_pull_request(tmp_path):
    """The head's config would let a HIGH finding through. It must be ignored."""
    assert run(FakeGitHub(), [bad()], tmp=tmp_path) == "failure"


def test_broken_base_config_fails_closed(tmp_path):
    fake = FakeGitHub()
    assert run(fake, [], config="nope: 1", tmp=tmp_path) == "failure"
    assert fake.bodies("PATCH", "check-runs")[-1]["status"] == "completed"


def test_crash_completes_the_check_without_leaking(tmp_path):
    fake = FakeGitHub()

    def boom(*a):
        raise RuntimeError("token ghs_x in message")
    assert process(fake.gh, event(), "g", tmp_path, None, boom) == "error"
    done = fake.bodies("PATCH", "check-runs")[-1]
    assert done["conclusion"] == "failure" and "ghs_x" not in json.dumps(done)


def test_annotations_go_in_fifties(tmp_path):
    fake = FakeGitHub()
    run(fake, [bad(i) for i in range(120)], tmp=tmp_path)
    sent = fake.bodies("PATCH", "check-runs")
    assert [len(b["output"]["annotations"]) for b in sent] == [50, 50, 20]
    assert ["conclusion" in b for b in sent] == [False, False, True]


def test_existing_comment_is_edited_even_on_page_two(tmp_path):
    other = {"id": 1, "body": "hi", "user": {"login": "sri"}}
    fake = FakeGitHub([other] * 100 + [{"id": 42, "body": MARKER + " old", "user": {"login": "my-gate[bot]"}}])
    run(fake, [], tmp=tmp_path)
    assert fake.bodies("PATCH", "comments/42") and not fake.bodies("POST", "issues/3/comments")


def test_someone_elses_copy_of_the_marker_is_left_alone(tmp_path):
    fake = FakeGitHub([{"id": 42, "body": MARKER, "user": {"login": "mallory"}}])
    run(fake, [], tmp=tmp_path)
    assert not fake.bodies("PATCH", "comments/42") and fake.bodies("POST", "issues/3/comments")


def test_checkout_is_inert_and_keeps_no_token(tmp_path, monkeypatch):
    src = tmp_path / "srv" / "o" / "r.git"
    src.mkdir(parents=True)

    def git(*a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=src, check=True,
                              capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    (src / "a.py").write_text("x = 1\n")
    (src / "link").symlink_to("/etc/passwd")
    git("add", ".")
    git("commit", "-qm", "1")
    dest = tmp_path / "work" / "head"
    checkout("o/r", git("rev-parse", "HEAD"), "ghs_secret", dest, base_url=f"file://{tmp_path}/srv")
    assert (dest / "a.py").read_text() == "x = 1\n"
    assert not (dest / "link").is_symlink()
    assert "ghs_secret" not in (dest / ".git/config").read_text()


@pytest.mark.parametrize("repo,sha", [("o/r", "--upload-pack=touch"), ("o/r", "main"), ("../../x", HEAD), ("o/r;x", HEAD)])
def test_checkout_rejects_odd_input(tmp_path, repo, sha):
    with pytest.raises(ValueError):
        checkout(repo, sha, "t", tmp_path / "x")


def test_token_travels_in_the_environment():
    assert "ghs_x" not in json.dumps(clone_auth("ghs_x"))     # base64 encoded in the header value
