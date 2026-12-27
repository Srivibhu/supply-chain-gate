"""Score scgate on the OWASP Benchmark for Python: 1,230 small Flask handlers, each labelled real bug or false alarm.

    python bench/owasp.py                  # downloads the pinned version (GPL-3.0, so it isn't copied into this repo)
    python bench/owasp.py --tool bandit    # the same scoring for another tool
    python bench/owasp.py --split dev      # odd-numbered cases, the only ones used while writing rules

The rules were written against the odd-numbered cases. The even-numbered ones ("heldout") were scored only
afterwards, so that is the number to quote. A case counts as flagged when the tool reports the case's own bug type
there; for scgate that means MEDIUM or higher, because LOW and INFO are notes.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from scgate.models import Severity  # noqa: E402
from scgate.scan import flow, tools  # noqa: E402

REPO, COMMIT = "https://github.com/OWASP-Benchmark/BenchmarkPython", "f129148"
CWE = {"cmdi": {77, 78}, "codeinj": {94, 95}, "deserialization": {502}, "hash": {327, 328, 916}, "ldapi": {90},
       "pathtraver": {22, 23, 36, 73}, "redirect": {601}, "securecookie": {614}, "sqli": {89}, "trustbound": {501},
       "weakrand": {330, 338}, "xpathi": {643}, "xss": {79, 80}, "xxe": {611}}
# Bandit files some checks under a neighbouring CWE. Credit it by check instead, import warnings aside.
BANDIT = {"B102": "codeinj", "B307": "codeinj", "B301": "deserialization", "B506": "deserialization",
          "B324": "hash", "B311": "weakrand", "B608": "sqli",
          **{f"B{n}": "xxe" for n in range(313, 321)}, **{f"B{n}": "cmdi" for n in range(602, 608)}}


def cwe_number(value) -> int:
    value = value[0] if isinstance(value, list) else value
    digits = "".join(c for c in str(value).split(":")[0] if c.isdigit())
    return int(digits or 0)


def category(rule: str, cwe) -> str | None:
    if rule[:4] in BANDIT:
        return BANDIT[rule[:4]]
    return next((c for c, ids in CWE.items() if cwe_number(cwe) in ids), None)


def scan(tool: str, code: Path, rules: Path | None) -> set[tuple[str, str]]:
    if tool == "flow":
        found = [f for f in flow.scan(code) if f.severity >= Severity.MEDIUM]
    elif tool == "bandit":
        found = tools.bandit(code)
    else:
        found = tools.semgrep(code, rules)
        if tool == "scgate":
            found = [f for f in [*found, *flow.scan(code), *tools.bandit(code)] if f.severity >= Severity.MEDIUM]
    return {(Path(f.path).stem, category(f.rule_id, f.extra.get("cwe", ""))) for f in found}


def score(rows, flagged) -> dict:
    by = collections.defaultdict(collections.Counter)
    for name, cat, real in rows:
        hit = (name, cat) in flagged
        for key in (cat, "all"):
            by[key]["tp" if real and hit else "fn" if real else "fp" if hit else "tn"] += 1
    out = {}
    for cat, n in by.items():
        out[cat] = {**{k: n[k] for k in ("tp", "fn", "fp", "tn")},
                    "recall": n["tp"] / ((n["tp"] + n["fn"]) or 1), "fpr": n["fp"] / ((n["fp"] + n["tn"]) or 1),
                    "precision": n["tp"] / ((n["tp"] + n["fp"]) or 1)}
    cats = [v for k, v in out.items() if k != "all"]
    out["owasp_score"] = sum(c["recall"] - c["fpr"] for c in cats) / len(cats)   # OWASP's own: average per bug type
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", choices=["scgate", "flow", "bandit", "semgrep"], default="scgate")
    ap.add_argument("--rules", type=Path, help="another Semgrep rules folder, with --tool semgrep")
    ap.add_argument("--split", choices=["dev", "heldout", "all"], default="heldout")
    ap.add_argument("--repo", type=Path, help="an existing checkout")
    ap.add_argument("--missed", action="store_true", help="list wrong answers (dev cases only)")
    ap.add_argument("-o", type=Path)
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        repo = a.repo or Path(tmp) / "b"
        if not a.repo:
            subprocess.run(["git", "clone", "-q", REPO, str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", COMMIT], check=True)
        with open(repo / "expectedresults-0.1.csv") as f:
            rows = [(r[0], r[1], r[2] == "true") for r in csv.reader(f) if r and r[0].startswith("BenchmarkTest")]
        keep = {"dev": (1,), "heldout": (0,), "all": (0, 1)}[a.split]
        rows = [r for r in rows if int(r[0][-5:]) % 2 in keep]
        flagged = scan(a.tool, repo.resolve(), a.rules and a.rules.resolve())
    s = score(rows, flagged)
    print(f"{a.tool}, {a.split}, {len(rows)} cases\n{'type':16}{'found':>9}{'false alarms':>14}")
    for cat in [*sorted(k for k in s if k not in ("all", "owasp_score")), "all"]:
        n = s[cat]
        print(f"{cat:16}{n['tp']:>4}/{n['tp'] + n['fn']:<4}{n['fp']:>9}/{n['fp'] + n['tn']:<4}")
    print(f"recall {s['all']['recall']:.1%}  precision {s['all']['precision']:.1%}  "
          f"false-alarm rate {s['all']['fpr']:.1%}  OWASP score {s['owasp_score']:.1%}")
    if a.missed and a.split == "dev":
        for name, cat, real in rows:
            if real != ((name, cat) in flagged):
                print(name, cat, "missed" if real else "false alarm")
    if a.o:
        a.o.write_text(json.dumps(s, indent=1) + "\n")


if __name__ == "__main__":
    main()
