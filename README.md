# scgate: a Python security scanner that follows user input across files

[![ci](https://github.com/Srivibhu/supply-chain-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/Srivibhu/supply-chain-gate/actions/workflows/ci.yml)
[![gate](https://github.com/Srivibhu/supply-chain-gate/actions/workflows/gate.yml/badge.svg)](https://github.com/Srivibhu/supply-chain-gate/actions/workflows/gate.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

scgate is a free static analysis tool (SAST) for Python web apps built with FastAPI, Flask or Django. It finds SQL
injection, command injection, path traversal, SSRF and routes that forgot their login check. It also finds leaked
secrets and vulnerable packages, and tells you whether your code actually reaches the vulnerable function. Use it on
your computer, or as a GitHub Action that blocks only the problems a pull request adds.

![The scgate dashboard, showing the path a value takes from a web request to a dangerous call](docs/dashboard.png)

## Start

```bash
pipx install git+https://github.com/Srivibhu/supply-chain-gate
scgate serve
```

Open http://localhost:8765 and paste a public GitHub link. The code is downloaded and read, never run. Or write one
HTML file: `scgate report path/to/project`

To check server setup files too (Docker, Terraform, Kubernetes), add `pipx install checkov`. Without it, that check is
listed as not finished.

## Add it to your pull requests

```yaml
# .github/workflows/scgate.yml
on: {pull_request: {}, push: {branches: [main]}}
permissions: {contents: read, security-events: write}
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Srivibhu/supply-chain-gate@v0.1.0
```

Results appear on the pull request and in the repository's Security tab.

## How it differs

- **It follows values between functions and files.** Semgrep's free edition says it analyses code
  [within a single function or file](https://github.com/semgrep/semgrep). scgate steps into your other files and classes,
  keeps dict and list entries apart, and notices checks such as `if not path.is_relative_to(root)`.
- **It compares routes.** If `/notes/{id}` asks for a login and `/notes/{id}/events` doesn't, it says so.
- **It asks whether a vulnerable package matters.** Affected functions are read from the fix commit, then searched for in
  your call graph.
- **It blocks only what is new**, using the base branch's rules, so a pull request can't loosen them.
- **A check that didn't finish is a failure**, never a silent pass.

Use something else when it fits better. [Semgrep](https://github.com/semgrep/semgrep) covers far more languages and has a
large team and rule library. [CodeQL](https://github.com/github/codeql) also follows values across files, is free for
public repositories, and is far more mature. [Trivy](https://github.com/aquasecurity/trivy) is the better choice for
containers. scgate is young and its depth is in Python.

## Benchmark

**Code scanning.** On the [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
(1,230 labelled test cases), scored on the half not used while writing the rules:

| | finds real bugs | precision | false-alarm rate | OWASP score |
| --- | --- | --- | --- | --- |
| scgate before the data-flow engine | 29% | 56% | 13% | 13% |
| Semgrep Community Edition, public Python rules | 32% | 58% | 14% | 16% |
| Bandit alone | 46% | 70% | 11% | 17% |
| scgate | **96%** | **92%** | 5% | **81%** |

Reproduce: `python bench/owasp.py` (downloads the pinned benchmark; GPL-3.0, so it is not vendored here).
The rules were written against the odd-numbered cases only; the table is the even-numbered half. Both halves come from
the same generator, so expect lower numbers on real projects. CodeQL and paid tools were not measured.

**Dependency reachability.** 25 public repositories, 3,272 pins, 651 advisories: 36 reachable, 215 possible,
371 unknown, 29 not reachable. Of 234 rated high or critical, 11 were reachable. Rows are in `bench/`.
These are this tool's verdicts, not ground truth.

## What it covers

| Language | Code rules | Known package problems | Path to the vulnerable function |
| --- | --- | --- | --- |
| Python (FastAPI, Flask, Django) | data-flow engine + Bandit + login-check comparison | yes | yes |
| JavaScript, TypeScript | 10 own rules | yes (npm, pnpm, yarn) | no, marked "unknown" |
| Go | 4 own rules | yes | no, marked "unknown" |
| Rust | none | yes | no, marked "unknown" |

Leaked passwords and server setup files are checked in every project. Look for credentials in old commits, even ones
deleted since: `scgate history path/to/repo`

## Package verdicts

| Verdict | Meaning | Default |
| --- | --- | --- |
| reachable | every step of a path was resolved | blocks at high severity |
| possible | a path exists, but one step is a call that can't be resolved | shown |
| unknown | no function data, no source, or code loaded by name | shown |
| not reachable | affected functions are known and nothing leads to them | folded away |

## Limits

- Arguments are not tracked: `yaml.load(x, Loader=SafeLoader)` is flagged.
- `getattr(obj, name)` with both unknown is not followed.
- A fix commit that also tidies a shared helper makes that helper look affected.
- C extensions, templates and entry-point plugins are not analysed.

## Develop

```bash
pip install -e '.[app,dev]' && pytest -q
```

See [CONTRIBUTING](CONTRIBUTING.md) to add a rule or report a false alarm, and [SECURITY](SECURITY.md) to report a problem
in scgate itself. `demo/bad.patch` is a small change the gate blocks.

## Credits

Advisory data: PyPA advisory database and GitHub Advisory Database, both CC-BY 4.0. Tools: Semgrep, Checkov,
Bandit, detect-secrets, ZAP. The idea of reading affected functions from a patch comes from
[duo-labs/narrow](https://github.com/duo-labs/narrow). Similar tools: ca9, ReachGuard, DepReach.
