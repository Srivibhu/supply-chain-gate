"""Markdown for the pull-request comment and SARIF 2.1.0 for GitHub code scanning."""
from __future__ import annotations

import re
from collections import Counter

from . import __version__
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


def sarif(findings: list[Finding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f.scanner}/{f.rule_id}"
        rule = rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f.message[:120] or rid},
                                      "properties": {"tags": ["security"], "security-severity": _SCORE[f.severity]}})
        if float(_SCORE[f.severity]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = _SCORE[f.severity]
        text = f.message + (f" Reachability: {f.reach.value}." if f.reach else "")
        results.append({"ruleId": rid, "level": _LEVEL[f.severity], "message": {"text": text},
                        "partialFingerprints": {"scgate/v1": f.fingerprint},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                            "region": {"startLine": max(f.line, 1)}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "scgate", "version": __version__, "informationUri":
                                          "https://github.com/Srivibhu/supply-chain-gate",
                                          "rules": list(rules.values())}}, "results": results}]}


_PALETTE = {"critical": "#b4232c", "high": "#d2601a", "medium": "#c99700", "low": "#4b7bec", "info": "#8a94a6"}


def html(d: Decision, repo: str = "") -> str:
    """One self-contained page summarising a gate run, the way Semgrep, Snyk and GitHub code scanning do."""
    groups = [("Blocking", d.blocking, "blocking"), ("To review", d.advisory, "review"),
              ("Not reachable", d.suppressed, "muted"), ("Already on base", d.existing, "muted"),
              ("Waived", d.waived, "muted")]
    counts = Counter(f.severity.name.lower() for f in d.blocking + d.advisory)
    bars = "".join(
        f'<div class="bar"><span class="dot" style="background:{_PALETTE[s]}"></span>{s}<b>{counts.get(s, 0)}</b></div>'
        for s in ("critical", "high", "medium", "low", "info"))
    status = "passed" if d.passed else "blocked"

    def esc(t: str) -> str:
        return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    def card(f: Finding) -> str:
        sev = f.severity.name.lower()
        reach = f.reach.value.replace("_", " ") if f.reach else ""
        trace = ""
        if f.trace:
            steps = "\n".join(esc(t) for t in f.trace)
            trace = f'<details><summary>how it is reached</summary><pre>{steps}</pre></details>'
        tag = f'<span class="reach">{reach}</span>' if reach else ""
        cwe = esc(f.extra.get("cwe", ""))
        return (f'<div class="card"><div class="line"><span class="sev" style="background:{_PALETTE[sev]}">{sev}</span>'
                f'<code>{esc(f.rule_id)}</code>{tag}<span class="cwe">{cwe}</span></div>'
                f'<div class="msg">{esc(f.message)}</div>'
                f'<div class="loc">{esc(f.path)}:{f.line}</div>'
                f'<div class="snip"><code>{esc(f.snippet)}</code></div>{trace}</div>')

    sections = ""
    for title, group, kind in groups:
        if not group:
            continue
        sections += (f'<section class="{kind}"><h2>{title} <span class="n">{len(group)}</span></h2>'
                     + "".join(card(f) for f in group) + "</section>")
    errors = ""
    if d.errors:
        errors = ('<section class="blocking"><h2>Scanner did not finish</h2>'
                  + "".join(f'<div class="card"><div class="msg">{esc(e)}</div></div>' for e in d.errors) + "</section>")
    title = f"scgate &middot; {esc(repo)}" if repo else "scgate report"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>
:root{{color-scheme:light dark}}
*{{box-sizing:border-box}}
body{{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0f1115;color:#e7e9ee}}
header{{padding:28px 32px;border-bottom:1px solid #242836;background:#151822}}
h1{{margin:0;font-size:20px}}h1 .st{{font-size:13px;padding:3px 10px;border-radius:999px;margin-left:10px;vertical-align:middle}}
.passed{{background:#1b5e20;color:#fff}}.blocked2{{background:#b4232c;color:#fff}}
.sub{{color:#8a94a6;font-size:13px;margin-top:6px}}
.bars{{display:flex;gap:18px;margin-top:16px;flex-wrap:wrap}}
.bar{{font-size:13px;color:#b7bdca}}.bar b{{margin-left:6px;color:#e7e9ee}}
.dot{{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}}
main{{padding:24px 32px;max-width:960px;margin:0 auto}}
h2{{font-size:15px;margin:26px 0 12px;color:#c7cdd9}}h2 .n{{color:#8a94a6}}
.card{{background:#151822;border:1px solid #242836;border-radius:10px;padding:14px 16px;margin-bottom:10px}}
section.blocking .card{{border-left:3px solid #b4232c}}
section.review .card{{border-left:3px solid #c99700}}
section.muted{{opacity:.75}}
.line{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.sev{{color:#fff;font-size:11px;font-weight:600;padding:2px 9px;border-radius:999px;text-transform:uppercase;letter-spacing:.03em}}
.reach{{font-size:11px;color:#b7bdca;border:1px solid #39405260;padding:1px 8px;border-radius:999px}}
.cwe{{font-size:11px;color:#8a94a6;margin-left:auto}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}}
.msg{{margin:9px 0 6px}}.loc{{color:#8a94a6;font-size:12.5px}}
.snip{{background:#0f1115;border-radius:6px;padding:8px 10px;margin-top:8px;overflow:auto}}.snip code{{color:#9fe8b0}}
details{{margin-top:8px}}summary{{cursor:pointer;color:#8a94a6;font-size:12.5px}}
pre{{background:#0f1115;border-radius:6px;padding:10px;overflow:auto;font-size:12px;color:#b7bdca}}
footer{{padding:20px 32px;color:#5c6473;font-size:12px;border-top:1px solid #242836}}
</style></head><body>
<header><h1>{title}<span class="st {'passed' if d.passed else 'blocked2'}">{status}</span></h1>
<div class="sub">{len(d.blocking)} blocking &middot; {len(d.advisory)} to review &middot; {len(d.suppressed)} not reachable &middot; {len(d.existing)} already on base &middot; {len(d.waived)} waived</div>
<div class="bars">{bars}</div></header>
<main>{errors}{sections or '<p class="sub">No findings.</p>'}</main>
<footer>Generated by scgate v{esc(__version__)} &middot; findings are this tool&rsquo;s verdicts, not confirmed vulnerabilities</footer>
</body></html>"""
