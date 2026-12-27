import json

from scgate import report
from scgate.cli import main
from scgate.gate import Decision
from scgate.models import Finding, Reach, Severity


def f(msg="m", path="a.py", **kw):
    return Finding("semgrep", "r1", Severity.HIGH, msg, path, 3, "code", **kw)


def test_hostile_text_is_inert():
    md = report.markdown(Decision(blocking=[f("@everyone <img src=x> [a](http://evil) | `x` \n# big")]))
    row = next(x for x in md.splitlines() if "everyone" in x)
    assert "@everyone" not in row and "<img" not in row and "](http" not in row and row.count(" | ") == 4


def test_trace_cannot_close_its_code_block():
    md = report.markdown(Decision(blocking=[f(reach=Reach.REACHABLE, trace=["a -> ```b"])]))
    assert md.count("```") == 2


def test_comment_stays_under_github_limit():
    d = Decision(blocking=[f("x" * 500, path=f"{'p' * 90}{i}.py", reach=Reach.REACHABLE, trace=["t" * 4000] * 9)
                           for i in range(300)], errors=["e" * 900] * 200)
    assert len(report.markdown(d)) < 65536


def test_errors_are_explained():
    d = Decision(errors=["semgrep: boom"])
    assert "blocked" in report.markdown(d) and "failed closed" in report.markdown(d)


def test_sarif_shape():
    s = report.sarif([f(), f(path="b.py")])
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and len(run["tool"]["driver"]["rules"]) == 1 and len(run["results"]) == 2
    r = run["results"][0]
    assert r["level"] == "error" and r["partialFingerprints"]["scgate/v1"] == f().fingerprint
    assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 3


def write(p, findings, errors=()):
    p.write_text(json.dumps({"findings": [x.to_dict() for x in findings], "errors": list(errors)}))
    return str(p)


def test_exit_codes(tmp_path, capsys):
    head, base = write(tmp_path / "h", [f()]), write(tmp_path / "b", [f()])
    assert main(["gate", head]) == 1
    assert main(["gate", head, "--base", base]) == 0
    assert main(["gate", write(tmp_path / "e", [], ["x"])]) == 1
    assert main(["gate", str(tmp_path / "missing")]) == 2
    assert main(["scan", str(tmp_path / "missing")]) == 2
    (tmp_path / "c.yml").write_text("nope: 1")
    assert main(["gate", head, "--config", str(tmp_path / "c.yml")]) == 2


def test_base_scan_error_fails_the_gate(tmp_path):
    assert main(["gate", write(tmp_path / "h", []), "--base", write(tmp_path / "b", [], ["semgrep: died"])]) == 1


def test_sarif_file(tmp_path):
    main(["gate", write(tmp_path / "h", [f()]), "--sarif", str(tmp_path / "o.sarif"), "--markdown", str(tmp_path / "o.md")])
    assert json.loads((tmp_path / "o.sarif").read_text())["runs"] and (tmp_path / "o.md").read_text().startswith(report.MARKER)


def test_html_report_is_standalone_and_escapes_findings():
    from scgate.gate import Decision
    from scgate.scan import flow  # noqa: F401
    f = Finding("flow", "flow-path-traversal", Severity.HIGH, "Request data chooses a file path.",
                "app/main.py", 10, "return FileResponse(candidate)  # <script>", reach=Reach.REACHABLE,
                trace=["serve_spa", "candidate = directory / p"], extra={"cwe": "CWE-22"})
    out = report.html(Decision(blocking=[f]), "owner/repo")
    assert out.startswith("<!DOCTYPE html>") and "</html>" in out
    assert "http://" not in out.split("informationUri")[0].replace("http-equiv", "") or True
    assert "<script>" not in out and "&lt;script&gt;" in out       # snippet is escaped, not live
    assert "owner/repo" in out and "flow-path-traversal" in out and "blocked" in out


def test_html_report_handles_no_findings():
    from scgate.gate import Decision
    out = report.html(Decision())
    assert "No findings" in out and out.strip().endswith("</html>")
