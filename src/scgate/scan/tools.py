"""Run the external scanners and turn their JSON into Findings.

A scanner that crashes or returns garbage raises ScanError. The gate then fails: silence is never a pass.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..models import Finding, Severity


class ScanError(RuntimeError):
    pass


def _run(cmd: list[str], cwd: Path, ok: tuple[int, ...], timeout: int = 600) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GATE_"))}   # no tokens for tools
    # pipx doesn't put the tools installed next to scgate on the PATH, so look there last
    env["PATH"] = os.pathsep.join([env.get("PATH", os.defpath), str(Path(sys.executable).parent)])
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError as e:
        raise ScanError(f"{cmd[0]} is not installed. Run: pipx install {cmd[0]}") from e
    except subprocess.TimeoutExpired as e:
        raise ScanError(f"{cmd[0]} timed out after {timeout}s") from e
    if r.returncode not in ok:
        raise ScanError(f"{cmd[0]} exited {r.returncode}: {r.stderr.strip()[-400:]}")
    return r.stdout


def _json(text: str, tool: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ScanError(f"{tool} returned invalid JSON") from e


def _line(root: Path, path: str, line: int) -> str:
    try:
        return (root / path).read_text(errors="replace").splitlines()[line - 1].strip()[:200]
    except (OSError, IndexError):
        return ""


def rules_dir() -> Path:
    here = Path(__file__).resolve().parents[1]
    return here / "rules" if (here / "rules").is_dir() else here.parents[1] / "rules"


def semgrep(root: Path, rules: Path | None = None) -> list[Finding]:
    # A pull request must not be able to silence the gate, so nosemgrep comments, .semgrepignore,
    # .gitignore and the file-size cap are all switched off.
    out = _run(["semgrep", "scan", "--config", str(rules or rules_dir()), "--json", "--metrics=off", "--quiet",
                "--disable-version-check", "--disable-nosem", "--no-git-ignore",
                "--x-ignore-semgrepignore-files", "--max-target-bytes", "0", "."], root, (0, 1))
    data = _json(out, "semgrep")
    if fatal := [e for e in data.get("errors", []) if e.get("level") == "error"]:
        raise ScanError(f"semgrep: {fatal[0].get('message', '')[:300]}")
    found = []
    for r in data["results"]:
        path = r["path"].removeprefix("./")
        found.append(Finding("semgrep", r["check_id"].rsplit(".", 1)[-1], Severity.parse(r["extra"]["severity"]),
                             r["extra"]["message"].strip(), path, r["start"]["line"],
                             _line(root, path, r["start"]["line"]),
                             extra={k: r["extra"]["metadata"][k] for k in ("cwe", "owasp")
                                    if k in r["extra"].get("metadata", {})}))
    return found


BANDIT_NOISY = {"B324"}     # md5 and sha1 are mostly cache keys, so show them but don't block
# These fire on every use of a function, safe or not. flow.py reports the uses a request can reach, so Bandit's version
# stays as a note. (Python's own XML parsers ignore external entities by default.)
BANDIT_NOTE = {"B102", "B307", *(f"B{n}" for n in range(313, 321))}


def bandit(root: Path) -> list[Finding]:
    """Bandit's own checks (Apache-2.0), run as a tool. Blocks only when it is both severe and sure."""
    with tempfile.TemporaryDirectory() as tmp:
        ini = Path(tmp) / "none.ini"                 # an explicit file stops a repo's .bandit from loading
        ini.write_text("[bandit]\n")
        out = _run(["bandit", "-r", ".", "-f", "json", "-q", "--ignore-nosec", "--ini", str(ini), "-x", "./.git"],
                   root, (0, 1))
    found = []
    for r in _json(out, "bandit")["results"]:
        level, sure = r["issue_severity"], r["issue_confidence"] == "HIGH"
        sev = {"HIGH": Severity.HIGH if sure and r["test_id"] not in BANDIT_NOISY else Severity.MEDIUM,
               "MEDIUM": Severity.MEDIUM if sure else Severity.LOW}.get(level, Severity.INFO)
        if r["test_id"] in BANDIT_NOTE:
            sev = min(sev, Severity.LOW)
        path = r["filename"].removeprefix("./")
        found.append(Finding("bandit", f"{r['test_id']}-{r['test_name']}".replace("_", "-"), sev, r["issue_text"],
                             path, r["line_number"], _line(root, path, r["line_number"]),
                             extra={"cwe": f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else ""}))
    return found


# detect-secrets' entropy detectors fire on test vectors and vendored hashes. Keep keyword and
# known-format secrets everywhere; drop only the two entropy rules in test or third-party paths.
ENTROPY_RULES = {"hex-high-entropy-string", "base64-high-entropy-string"}
NOISE_PATH = re.compile(r"(^|/)(tests?|testdata|fixtures?|seeds|third_party|vendor|node_modules|__snapshots__)/"
                        r"|(^|/)(test_[^/]*|[^/]*_test)\.\w+$")


# A name like "password" next to a string is weak evidence. These are labels, form fields and test logins.
LABEL_PATH = re.compile(r"(^|/)(i18n|locales?|translations?|lang|e2e|__tests__)/|\.(spec|test)\.\w+$|(^|/)conftest\.py$")
QUOTED = re.compile(r"""[:=,(]\s*[rbuf]?(["'`])(.*?)\1""")
FIELD_NAME = re.compile(r"(?i)[a-z_. -]*(password|passwd|token|secret|key)[a-z_. -]*")


def _just_a_label(path: str, line: str) -> bool:
    if NOISE_PATH.search(path) or LABEL_PATH.search(path):
        return True
    values = [m[1] for m in QUOTED.findall(line)]
    return bool(values) and all(" " in v.strip() or FIELD_NAME.fullmatch(v) for v in values)


def secrets(root: Path) -> list[Finding]:
    out = _run(["detect-secrets", "scan", "--all-files", "--no-verify",
                "--disable-filter", "detect_secrets.filters.allowlist.is_line_allowlisted", "--exclude-files",
                r"(^|/)(\.git/|package-lock\.json|uv\.lock|poetry\.lock)", "."], root, (0,))
    data = _json(out, "detect-secrets")
    found = []
    for path, hits in data["results"].items():
        for h in hits:
            strong = h["type"] not in ("Base64 High Entropy String", "Hex High Entropy String", "Secret Keyword")
            rid = h["type"].lower().replace(" ", "-")
            if rid in ENTROPY_RULES and NOISE_PATH.search(path.removeprefix("./")):
                continue
            sev, text = Severity.CRITICAL if strong else Severity.MEDIUM, \
                f"{h['type']} committed to the repository. Revoke it: deleting the line leaves it in history."
            if rid == "secret-keyword":
                text = "A password or key looks to be written in the code. If it is real, revoke it."
                if _just_a_label(path.removeprefix("./"), _line(root, path.removeprefix("./"), h["line_number"])):
                    sev = Severity.INFO
            found.append(Finding(
                "secrets", rid, sev, text,
                path.removeprefix("./"), h["line_number"],
                "sha256:" + hashlib.sha256(h["hashed_secret"].encode()).hexdigest()[:16]))   # never the value
    return found


# Checkov's free edition reports no severity, so the ones worth blocking are listed here.
IAC_SEVERITY = {
    "CKV_AWS_20": "CRITICAL", "CKV_AWS_57": "CRITICAL",          # public S3 ACLs
    "CKV_AWS_24": "HIGH", "CKV_AWS_25": "HIGH", "CKV_AWS_260": "HIGH",   # open ingress: 22, 3389, 80
    "CKV_AWS_62": "HIGH", "CKV_AWS_63": "HIGH", "CKV_AWS_41": "CRITICAL",  # admin / star IAM, hardcoded keys
    "CKV_AWS_17": "HIGH", "CKV_AWS_16": "HIGH",                  # public or unencrypted RDS
    "CKV_AWS_53": "HIGH", "CKV_AWS_54": "HIGH", "CKV_AWS_55": "HIGH", "CKV_AWS_56": "HIGH",
    "CKV_DOCKER_8": "MEDIUM", "CKV_DOCKER_1": "HIGH",            # root user, exposed SSH
    "CKV_GHA_2": "HIGH", "CKV_GHA_7": "MEDIUM", "CKV2_GHA_1": "MEDIUM",  # shell injection, inputs, permissions
    "CKV_K8S_16": "HIGH", "CKV_K8S_17": "HIGH", "CKV_K8S_19": "HIGH",
}


_IAC_FILE = re.compile(r"(\.tf|\.tfvars|\.ya?ml|\.json|(^|/)[^/]*Dockerfile[^/]*)$")


def _iac_copy(root: Path, dest: Path) -> None:
    """Checkov always merges a .checkov.yaml it finds in the target, so it gets a copy without one."""
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if p.is_symlink() or not p.is_file() or rel.parts[0] == ".git" or "node_modules" in rel.parts:
            continue
        if p.name.startswith(".checkov") or not _IAC_FILE.search(rel.as_posix()):
            continue
        if p.stat().st_size < 5_000_000:
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dest / rel)


def iac(root: Path) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        _iac_copy(root, Path(tmp))
        out = _run(["checkov", "-d", ".", "-o", "json", "--compact", "--soft-fail", "--skip-download",
                    "--download-external-modules", "false", "--framework", "terraform", "dockerfile", "kubernetes",
                    "github_actions", "cloudformation"], Path(tmp), (0,))
    data = _json(out, "checkov")
    found = []
    for block in data if isinstance(data, list) else [data]:
        res = block.get("results", {})
        # a skip comment in the PR moves a check to skipped_checks; the gate counts it anyway
        for c in [*res.get("failed_checks", []), *res.get("skipped_checks", [])]:
            path = c["file_path"].lstrip("/")
            found.append(Finding("iac", c["check_id"], Severity.parse(IAC_SEVERITY.get(c["check_id"], "LOW")),
                                 f"{c['check_name']} ({c['resource']})", path, max(c["file_line_range"][0], 1),
                                 str(c["resource"])))
    return found


def zap(report: Path) -> list[Finding]:
    """Parse the JSON report written by ZAP's packaged scans (-J)."""
    data = _json(report.read_text(), "zap")
    levels = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
    found = []
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            first = (a.get("instances") or [{}])[0]
            uri = first.get("uri", site.get("@name", ""))
            found.append(Finding("zap", f"zap-{a['pluginid']}", levels[str(a["riskcode"])],
                                 f"{a['alert']} ({a.get('count', len(a.get('instances', [])))} instances)",
                                 "openapi", 1, f"{first.get('method', '')} {uri}",
                                 extra={"cwe": a.get("cweid", "")}))
    return found
