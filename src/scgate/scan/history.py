"""Find credentials in any commit, including ones deleted since. Values are never returned, only a short hash."""
from __future__ import annotations

import hashlib
import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

FORMATS = {
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    "stripe-live-key": re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
}
NAMED = re.compile(r"""(?i)\b([\w.-]*(?:secret|token|passw(?:or)?d|api_?key)[\w.-]*)['"]?\s*[:=]\s*['"]([^'"\s]{16,})['"]""")
PLACEHOLDER = re.compile(r"(?i)your|example|change|placeholder|dummy|fake|test|xxx|<|\{|\$|https?://|_here|dev-")
SKIP = re.compile(r"(^|/)(\.?venv|site-packages|node_modules)/|(package-lock\.json|\.lock)$")


@dataclass(frozen=True)
class Leak:
    kind: str
    name: str
    path: str
    commit: str
    digest: str          # tells two leaks apart without revealing either
    still_present: bool


def entropy(s: str) -> float:
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def candidates(line: str) -> list[tuple[str, str, str]]:
    out = [(kind, "", m[0]) for kind, rx in FORMATS.items() for m in rx.finditer(line)]
    for m in NAMED.finditer(line):
        if not PLACEHOLDER.search(m[2]) and entropy(m[2]) >= 3 and re.search(r"\d", m[2]):
            if not any(m[2] in v or v in m[2] for _, _, v in out):
                out.append(("named-secret", m[1], m[2]))
    return out


def scan(repo: Path) -> list[Leak]:
    if subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=repo, capture_output=True, text=True,
                      check=True).stdout.strip() != "false":
        raise ValueError("shallow clone: old commits are missing. Run git fetch --unshallow first")
    log = subprocess.run(["git", "log", "--all", "--reverse", "-p", "-U0", "-m", "--no-color", "--no-ext-diff",
                          "--no-textconv", "--format=%x00%h"], cwd=repo, capture_output=True, check=True, timeout=600
                         ).stdout.decode(errors="replace")
    found: dict[tuple, tuple] = {}
    commit = path = ""
    for line in log.split("\n"):
        if line.startswith("\0"):
            commit = line[1:]
        elif line.startswith("+++ "):
            path = line[4:].removeprefix("b/").strip('"')
        elif line.startswith("+") and not SKIP.search(path):
            for kind, name, value in candidates(line[1:]):
                found.setdefault((kind, value), (name, path, commit))
    out = []
    for (kind, value), (name, where, first) in found.items():
        # -f - keeps the value out of the process list
        now = subprocess.run(["git", "grep", "-qF", "-f", "-", "HEAD"], cwd=repo, input=value.encode(), capture_output=True)
        out.append(Leak(kind, name, where, first, hashlib.sha256(value.encode()).hexdigest()[:8], now.returncode == 0))
    return out
