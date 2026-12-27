"""Pins, advisory matching, symbol mining and safe unpacking."""
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile

import pytest

from scgate.deps import advisories, fetch, manifest
from scgate.deps.advisories import OsvApi, cvss3_severity, from_osv, match
from scgate.deps.symbols import SymbolSource, changed_symbols, definitions, mine_commit
from scgate.models import Severity


def test_requirements_forms(tree):
    root = tree({"requirements.txt": """\
        # comment
        Flask==2.0.1  # inline
        PyYAML==5.3 \\
            --hash=sha256:abc
        requests[socks]==2.25.0 ; python_version >= "3"
        old==1.0 ; python_version < "3"
        loose>=1.0
        wild==1.*
        --index-url https://example.com
        git+https://github.com/x/y
        -r more/extra.txt
        """, "more/extra.txt": "idna==2.10\n"})
    deps, unpinned = manifest.discover(root)
    assert {(d.name, d.version, d.path, d.line) for d in deps} == {
        ("flask", "2.0.1", "requirements.txt", 2), ("pyyaml", "5.3", "requirements.txt", 3),
        ("requests", "2.25.0", "requirements.txt", 5), ("idna", "2.10", "more/extra.txt", 1)}
    assert {"loose", "wild"} <= set(unpinned)


def test_include_cannot_leave_the_repo(tree, tmp_path):
    (tmp_path / "secret.txt").write_text("evil==1.0\n")
    deps, _ = manifest.discover(tree({"requirements.txt": "-r ../secret.txt\n"}))
    assert deps == []


def test_include_loop_ends(tree):
    deps, _ = manifest.discover(tree({"requirements.txt": "-r requirements-b.txt\na==1\n",
                                      "requirements-b.txt": "-r requirements.txt\nb==1\n"}))
    assert {d.name for d in deps} == {"a", "b"}


def test_uv_lock(tree):
    deps, _ = manifest.discover(tree({"uv.lock": """\
        version = 1
        [[package]]
        name = "me"
        version = "0.1"
        source = { editable = "." }
        [[package]]
        name = "Jinja2"
        version = "3.0.0"
        source = { registry = "https://pypi.org/simple" }
        """}))
    assert [(d.name, d.version, d.line) for d in deps] == [("jinja2", "3.0.0", 7)]


def osv(events, versions=(), **kw):
    return {"id": kw.pop("id", "PYSEC-1"), "summary": "s", "affected": [
        {"package": {"name": "Pkg", "ecosystem": "PyPI"}, "versions": list(versions),
         "ranges": [{"type": "ECOSYSTEM", "events": events}]}], **kw}


@pytest.mark.parametrize("version,hit", [("0.9", False), ("1.0", True), ("1.4.9", True), ("1.5", False),
                                         ("1.5rc1", True), ("2.0", True), ("2.3", False)])
def test_two_ranges(version, hit):
    a = from_osv(osv([{"introduced": "2.0"}, {"fixed": "2.3"}, {"introduced": "1.0"}, {"fixed": "1.5"}]), "pkg")
    assert a.affects(version) is hit


def test_last_affected_is_inclusive():
    a = from_osv(osv([{"introduced": "0"}, {"last_affected": "1.2"}]), "pkg")
    assert a.affects("1.2") and not a.affects("1.2.1")


def test_withdrawn_never_matches():
    assert not from_osv(osv([{"introduced": "0"}], withdrawn="2026-01-01T00:00:00Z"), "pkg").affects("1.0")


def test_other_package_in_same_record_is_ignored():
    assert not from_osv(osv([{"introduced": "0"}]), "different").affects("1.0")


def test_aliases_merge_into_one_finding():
    class DB:
        def lookup(self, _):
            return [from_osv(osv([{"introduced": "0"}], id="PYSEC-1", aliases=["CVE-1"]), "pkg"),
                    from_osv(osv([{"introduced": "0"}], id="GHSA-1", aliases=["CVE-1"]), "pkg")]
    got = match(DB(), "pkg", "1.0")
    assert len(got) == 1 and "GHSA-1" in got[0].aliases


@pytest.mark.parametrize("vector,want", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Severity.CRITICAL),      # 9.8
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", Severity.HIGH),          # 7.5
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Severity.MEDIUM),        # 6.1
    ("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", Severity.LOW),           # 2.0
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", Severity.INFO),
    ("CVSS:4.0/AV:N", None), ("garbage", None)])
def test_cvss(vector, want):
    assert cvss3_severity(vector) is want


def test_commit_links_are_normalised():
    a = from_osv(osv([{"introduced": "0"}], references=[
        {"url": "https://github.com/O/R/commit/ABCDEF1"}, {"url": "https://github.com/o/r/commit/abcdef1.patch"},
        {"url": "https://github.com/o/r/pull/3"}, {"url": "https://gitlab.com/o/r/commit/abcdef1"}]), "pkg")
    assert a.fix_commits == [("https://github.com/o/r", "abcdef1")]


def test_osv_api_follows_pages():
    pages = [{"vulns": [osv([{"introduced": "0"}], id="A")], "next_page_token": "t"},
             {"vulns": [osv([{"introduced": "0"}], id="B")]}]
    sent = []

    def opener(req, timeout):
        sent.append(json.loads(req.data))
        return io.BytesIO(json.dumps(pages[len(sent) - 1]).encode())
    assert [a.id for a in OsvApi(opener).lookup("pkg")] == ["A", "B"]
    assert sent[1]["page_token"] == "t"


def test_github_database_adds_wider_ranges(tmp_path):
    """Real case: PyPA lists Django 4.2+ for CVE-2025-48432, GitHub lists everything below 4.2.22."""
    pypa, gh = tmp_path / "pypa/vulns/django", tmp_path / "gh/advisories/github-reviewed/2025"
    pypa.mkdir(parents=True)
    gh.mkdir(parents=True)

    def rec(i, start, alias):
        return json.dumps({"id": i, "aliases": [alias], "affected": [{"package": {"name": "Django", "ecosystem": "PyPI"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": start}, {"fixed": "4.2.22"}]}]}]})
    (pypa / "a.yaml").write_text(rec("PYSEC-2025-47", "4.2", "CVE-2025-48432"))
    (gh / "a.json").write_text(rec("GHSA-7xr5-9hcq-chf9", "0", "CVE-2025-48432"))
    db = advisories.open_local([tmp_path / "pypa", tmp_path / "gh"])
    assert [a.id for a in match(db, "django", "3.2")] == ["GHSA-7xr5-9hcq-chf9"]
    assert [a.id for a in match(db, "django", "4.2.1")] == ["PYSEC-2025-47"]


def test_missing_database_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        advisories.LocalDB(tmp_path / "nope")


BEFORE = '''
"""Doc."""
LIMIT = 10
RX = re.compile("(a+)+")
def safe(x):
    return x
def bad(x):
    """old doc"""
    return eval(x)
class C:
    flag = True
    def m(self): return 1
    def n(self): return 2
'''


def test_only_real_changes_count():
    after = BEFORE.replace("return eval(x)", "return int(x)").replace("return 2", "return 3").replace("Doc.", "New.")
    assert changed_symbols(BEFORE, after) == {"bad", "C.n"}


def test_comments_docstrings_and_layout_do_not_count():
    after = BEFORE.replace('"""old doc"""', '"""new doc"""').replace("    return x\n", "    # note\n    return  x\n\n")
    assert changed_symbols(BEFORE, after) == set()


def test_changed_constant_and_class_attribute():
    after = BEFORE.replace("(a+)+", "a+").replace("flag = True", "flag = False")
    assert changed_symbols(BEFORE, after) == {"RX", "C"}


def test_removed_function_counts_and_added_does_not():
    after = BEFORE.replace("def safe(x):\n    return x\n", "def added(x):\n    return x\n")
    assert changed_symbols(BEFORE, after) == {"safe"}


def test_release_commit_gives_no_symbols():
    """Real case: an HTTPie advisory links the commit that bumped the release date."""
    assert changed_symbols("__version__ = '1'\n__date__ = 'a'\nVERSION = 1\n", "__version__ = '2'\n__date__ = 'b'\nVERSION = 2\n") == set()


def test_definitions_inside_try_are_seen():
    assert "f" in definitions("try:\n    import x\nexcept ImportError:\n    def f(): pass\n")


def test_mining_a_local_commit(tmp_path, monkeypatch):
    """Real git, no network: the url is rewritten to a local repository."""
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "tests").mkdir()

    def git(*a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=src, check=True,
                              capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    git("config", "uploadpack.allowFilter", "true")
    (src / "pkg/a.py").write_text(BEFORE)
    (src / "tests/test_a.py").write_text("def test(): pass\n")
    (src / "enc.c").write_text("int a;")
    git("add", ".")
    git("commit", "-qm", "1")
    (src / "pkg/a.py").write_text(BEFORE.replace("eval(x)", "int(x)"))
    (src / "tests/test_a.py").write_text("def test(): assert 1\n")
    (src / "enc.c").write_text("int b;")
    git("commit", "-qam", "fix")
    sha = git("rev-parse", "HEAD")
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.file://{src}.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "https://github.com/o/r")
    assert mine_commit("https://github.com/o/r", sha) == {"pkg/a.py": ["bad"], "(native code)": ["enc.c"]}


@pytest.mark.parametrize("repo,sha", [("https://evil.com/o/r", "abcdef1"), ("https://github.com/o/r", "--upload-pack=x"),
                                      ("https://github.com/o/r;id", "abcdef1")])
def test_mining_rejects_odd_input(repo, sha):
    assert mine_commit(repo, sha) == {}


def test_curated_beats_mined_and_failures_are_retried(tmp_path):
    cur = tmp_path / "s.yaml"
    cur.write_text("CVE-9: {symbols: {pkg.mod: [f]}, safe_wrappers: ['pkg:ok'], source: x}\n")
    calls = []
    src = SymbolSource(cur, tmp_path / "c", lambda r, s: calls.append(s) or ({} if len(calls) == 1 else {"p.py": ["g"]}))
    a = from_osv(osv([{"introduced": "0"}], aliases=["CVE-9"]), "pkg")
    assert src.lookup(a) == ({"pkg.mod": ["f"]}, "curated") and src.barriers(a) == {"pkg:ok"}
    b = from_osv(osv([{"introduced": "0"}], references=[{"url": "https://github.com/o/r/commit/abcdef1"}]), "pkg")
    assert src.lookup(b) == ({}, "none")
    assert src.lookup(b)[0] == {"p.py": ["g"]}
    assert src.lookup(b)[0] == {"p.py": ["g"]} and len(calls) == 2      # third read came from the cache


def test_wheel_path_escape(tmp_path):
    w = tmp_path / "x.whl"
    with zipfile.ZipFile(w, "w") as z:
        z.writestr("../evil.py", "x")
    with pytest.raises(ValueError, match="unsafe"):
        fetch.safe_extract(w, tmp_path / "site")
    assert not (tmp_path / "evil.py").exists()


def sdist_bytes(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text)
            t.addfile(info, io.BytesIO(text.encode()))
    return buf.getvalue()


def test_sdist_is_unpacked_never_run(tmp_path):
    data = sdist_bytes({"p-1/setup.py": "raise SystemExit('ran!')", "p-1/lib3/p/__init__.py": "A=1", "p-1/lib/p/__init__.py": "A=2"})
    meta = {"urls": [{"packagetype": "sdist", "filename": "p-1.tar.gz", "url": "https://files.pythonhosted.org/p",
                      "digests": {"sha256": hashlib.sha256(data).hexdigest()}}]}
    got = fetch.download_sdist("p", "1", tmp_path / "s", lambda u: json.dumps(meta).encode() if u.endswith("json") else data)
    fetch.extract_sdist(got, tmp_path / "site")
    assert (tmp_path / "site/p/__init__.py").read_text() == "A=1"
    assert not (tmp_path / "site/setup.py").exists()


def test_sdist_with_wrong_hash_is_refused(tmp_path):
    meta = {"urls": [{"packagetype": "sdist", "filename": "p-1.tar.gz", "url": "https://x", "digests": {"sha256": "0" * 64}}]}
    with pytest.raises(ValueError, match="hash"):
        fetch.download_sdist("p", "1", tmp_path, lambda u: json.dumps(meta).encode() if u.endswith("json") else b"zz")


def test_sdist_path_escape(tmp_path):
    a = tmp_path / "a.tar.gz"
    a.write_bytes(sdist_bytes({"p-1/../../evil.py": "x"}))
    with pytest.raises(ValueError, match="unsafe"):
        fetch.extract_sdist(a, tmp_path / "site")
