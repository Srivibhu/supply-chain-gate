"""Markdown for the pull-request comment and SARIF 2.1.0 for GitHub code scanning."""
from __future__ import annotations

import re

from . import __version__, guide
from .gate import Decision
from .models import Finding, Severity

MARKER = "<!-- scgate -->"
LIMIT = 60000                       # GitHub rejects comments above 65,536 characters


def clean(text: str, limit: int = 180) -> str:
    """Findings quote code from the pull request, so treat the text as hostile markdown."""
    text = re.sub(r"[\r\n]+", " ", str(text))[:limit]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")
    text = text.replace("`", "'").replace("[", "\\[").replace("](", "]\\(")
    return re.sub(r"@(?=\w)", "@\u200b", text)            # no pings


def _row(f: Finding) -> str:
    reach = f.reach.value.replace("_", " ") if f.reach else "-"
    fix = f" Fixed in {clean(', '.join(f.extra['fixed'][:3]))}." if f.extra.get("fixed") else ""
    return (f"| {f.severity.name.lower()} | {clean(f.rule_id)} | `{clean(f.path)}:{f.line}` | {reach} | "
            f"{clean(f.message)}{fix} |")


def _table(findings: list[Finding], cap: int = 40) -> list[str]:
    out = ["| Severity | Rule | Where | Reach | What |", "| --- | --- | --- | --- | --- |"]
    out += [_row(f) for f in findings[:cap]]
    if len(findings) > cap:
        out.append(f"\n{len(findings) - cap} more in the full report.")
    return out


def markdown(d: Decision) -> str:
    out = [MARKER, f"### Supply-chain gate: {'passed' if d.passed else 'blocked'}", ""]
    out.append(f"{len(d.blocking)} blocking, {len(d.advisory)} to review, {len(d.suppressed)} advisories not "
               f"reachable, {len(d.existing)} already on the base branch, {len(d.waived)} waived.")
    if d.errors:
        out += ["", "**The gate failed closed because a scanner did not finish:**", ""]
        out += [f"- {clean(e, 400)}" for e in d.errors]
    if d.blocking:
        out += ["", "**Blocking**", "", *_table(d.blocking)]
        for f in [f for f in d.blocking if f.trace][:5]:
            steps = "\n".join(re.sub(r"`", "'", t) for t in f.trace)[:3000]
            out += ["", f"<details><summary>How {clean(f.rule_id)} is reached</summary>", "", "```text", steps,
                    "```", "", "</details>"]
    for title, group in (("To review", d.advisory), ("Not reachable", d.suppressed), ("Waived", d.waived)):
        if group:
            out += ["", f"<details><summary>{title} ({len(group)})</summary>", "", *_table(group), "", "</details>"]
    text = "\n".join(out)
    return text if len(text) <= LIMIT else text[:LIMIT] + "\n\nReport cut to fit."


_LEVEL = {Severity.INFO: "note", Severity.LOW: "note", Severity.MEDIUM: "warning", Severity.HIGH: "error",
          Severity.CRITICAL: "error"}
_SCORE = {Severity.INFO: "0.0", Severity.LOW: "3.0", Severity.MEDIUM: "5.5", Severity.HIGH: "8.0",
          Severity.CRITICAL: "9.5"}


def _where(path: str, line: int, text: str = "") -> dict:
    out = {"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": max(line, 1)}}}
    return {**out, "message": {"text": text}} if text else out


def _rule(rid: str, f: Finding) -> dict:
    out: dict = {"id": rid, "name": f.rule_id, "shortDescription": {"text": f.message[:120] or rid},
                 "properties": {"tags": ["security"], "security-severity": _SCORE[f.severity]}}
    if n := guide.cwe(f):
        out["properties"]["tags"].append(f"external/cwe/cwe-{n:03d}")
    if k := guide.key(f):
        g = guide.lookup(k)
        out["shortDescription"]["text"] = g["title"]
        text = f"**Why it matters.** {g['why']}\n\n**Fix.** {g['fix']}"
        if g["good"]:
            text += f"\n\n```\n{g['good']}\n```"
        out["help"] = {"text": f"{g['why']} {g['fix']}", "markdown": text}
    return out


def sarif(findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f.scanner}/{f.rule_id}"
        rule = rules.setdefault(rid, _rule(rid, f))
        if float(_SCORE[f.severity]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = _SCORE[f.severity]
        text = f.message + (f" Reachability: {f.reach.value}." if f.reach else "")
        result = {"ruleId": rid, "level": _LEVEL[f.severity], "message": {"text": text},
                  "partialFingerprints": {"scgate/v1": f.fingerprint}, "locations": [_where(f.path, f.line)]}
        if len(steps := f.extra.get("steps", [])) > 1:         # GitHub shows these behind "Show paths"
            result["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": _where(x["path"], x["line"], x["label"])} for x in steps]}]}]
        results.append(result)
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "scgate", "version": __version__, "informationUri":
                                          "https://github.com/Srivibhu/supply-chain-gate",
                                          "rules": list(rules.values())}}, "results": results}]}
