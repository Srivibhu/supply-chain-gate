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

Look for credentials in old commits, even ones deleted since: `scgate history path/to/repo`

## What it covers

| Language | Code rules | Known package problems | Path to the vulnerable function |
| --- | --- | --- | --- |
| Python (FastAPI, Flask, some Django) | 22 own rules, Bandit, login-check comparison | yes | yes |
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

25 public repositories, 3,272 pins, 651 advisories: 36 reachable, 215 possible, 371 unknown, 29 not reachable.
Of 234 rated high or critical, 11 were reachable. Rows are in `bench/`; rerun with `tools/benchmark.py`.
These are this tool's verdicts, not ground truth. `bench/review.csv` has a column for a human check.

## Limits

- Arguments are not tracked: `yaml.load(x, Loader=SafeLoader)` is flagged.
- `getattr(obj, name)` with both unknown is not followed.
- A fix commit that also tidies a shared helper makes that helper look affected.
- C extensions, templates and entry-point plugins are not analysed.

## Credits

Advisory data: PyPA advisory database and GitHub Advisory Database, both CC-BY 4.0. Tools: Semgrep, Checkov,
Bandit, detect-secrets, ZAP. The idea of reading affected functions from a patch comes from
[duo-labs/narrow](https://github.com/duo-labs/narrow). Similar tools: ca9, ReachGuard, DepReach.
