# Supply-Chain Security Gate

A pull-request check, strongest on Python web apps. It scans code, secrets, infrastructure files and dependencies, and
blocks only what the change adds. For each dependency advisory it checks whether your code can reach the
affected function, and shows the path.

```text
critical  PYSEC-2021-142  pyyaml 5.3.1  reachable
app:config -> yaml:load  [app.py:21]
```

## Try it

```bash
pipx install semgrep==1.190.0 && pipx install checkov && pipx install detect-secrets==1.5.0
pip install -e '.[app,dev]'
pytest -q
scgate scan demo -o base.json
```

`demo/bad.patch` is a change the gate blocks. `demo/expected-report.md` is the result.

## See the results

**Paste a link.** `scgate serve` opens a page on your own computer. Paste a public GitHub link and read the dashboard.
The project's code is downloaded and read, never run. For one file instead: `scgate report https://github.com/owner/name`

**On every pull request.** Results appear on the pull request and in the repository's Security tab.

```yaml
# .github/workflows/scgate.yml
on: {pull_request: {}, push: {branches: [main]}}
permissions: {contents: read, security-events: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Srivibhu/supply-chain-gate@main
```

The dashboard shows each value's path through the code, why it matters and a fix. You can search, filter, group, mark
findings as ignored with a reason, copy them as waivers, and export CSV. Your marks stay in your browser.

Look for credentials in old commits, even ones deleted since: `scgate history path/to/repo`

## What it covers

| Language | Code rules | Known package problems | Path to the vulnerable function |
| --- | --- | --- | --- |
| Python (FastAPI, Flask, Django) | data-flow engine + Bandit + login-check comparison | yes | yes |
| JavaScript, TypeScript | 10 own rules | yes (npm, pnpm, yarn) | no, marked "unknown" |
| Go | 4 own rules | yes | no, marked "unknown" |
| Rust | none | yes | no, marked "unknown" |

Leaked passwords and server setup files are checked in every project.

## Verdicts

| Verdict | Meaning | Default |
| --- | --- | --- |
| reachable | every step of a path was resolved | blocks at high severity |
| possible | a path exists, but one step is a call that can't be resolved | shown |
| unknown | no function data, no source, or code loaded by name | shown |
| not reachable | affected functions are known and nothing leads to them | folded away |

## Benchmark

**Code scanning.** On the [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
(1,230 labelled test cases), scored on the half not used while writing the rules:

| | finds real bugs | precision | false-alarm rate | OWASP score |
| --- | --- | --- | --- | --- |
| scgate before the data-flow engine | 29% | 56% | 13% | 13% |
| Semgrep's public Python rules | 32% | 58% | 14% | 16% |
| Bandit alone | 46% | 70% | 11% | 17% |
| scgate | **96%** | **92%** | 5% | **81%** |

Reproduce: `python bench/owasp.py` (downloads the pinned benchmark; GPL-3.0, so it is not vendored here).
The rules were written against the odd-numbered cases only; the table is the even-numbered half. Both halves come from
the same generator, so expect lower numbers on real projects.

**Dependency reachability.** 25 public repositories, 3,272 pins, 651 advisories: 36 reachable, 215 possible,
371 unknown, 29 not reachable. Of 234 rated high or critical, 11 were reachable. Rows are in `bench/`.
These are this tool's verdicts, not ground truth.

## Limits

- Arguments are not tracked: `yaml.load(x, Loader=SafeLoader)` is flagged.
- `getattr(obj, name)` with both unknown is not followed.
- A fix commit that also tidies a shared helper makes that helper look affected.
- C extensions, templates and entry-point plugins are not analysed.

## Credits

Advisory data: PyPA advisory database and GitHub Advisory Database, both CC-BY 4.0. Tools: Semgrep, Checkov,
Bandit, detect-secrets, ZAP. The idea of reading affected functions from a patch comes from
[duo-labs/narrow](https://github.com/duo-labs/narrow). Similar tools: ca9, ReachGuard, DepReach.
