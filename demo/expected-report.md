<!-- scgate -->
### Supply-chain gate: blocked

3 blocking, 0 to review, 5 advisories not reachable, 22 already on the base branch, 0 waived.

**Blocking**

| Severity | Rule | Where | Reach | What |
| --- | --- | --- | --- | --- |
| critical | PYSEC-2021-142 | `requirements.txt:14` | reachable | pyyaml 5.3.1: A vulnerability was discovered in the PyYAML library in versions before 5.4, where it is susceptible to arbitrary code execution when it processes untrusted YAML file Fixed in 5.4. |
| high | unsafe-deserialization | `app.py:21` | - | Loading this format can run code chosen by whoever wrote the data. Use JSON or yaml.safe_load. |
| high | fastapi-sql-injection | `app.py:26` | - | Request data reaches a SQL string. Use bound parameters, for example text("... WHERE id = :id") with {"id": value}. |

<details><summary>How PYSEC-2021-142 is reached</summary>

```text
app:config -> yaml:load  [app.py:21]
```

</details>

<details><summary>Not reachable (5)</summary>

| Severity | Rule | Where | Reach | What |
| --- | --- | --- | --- | --- |
| high | PYSEC-2026-1942 | `requirements.txt:2` | not reachable | starlette 0.41.3: Starlette vulnerable to O(n^2) DoS via Range header merging in ''starlette.responses.FileResponse'' Fixed in 0.49.1. |
| high | PYSEC-2026-2281 | `requirements.txt:2` | not reachable | starlette 0.41.3: Starlette is a lightweight ASGI framework/toolkit. In versions 1.0.1 and earlier, StaticFiles on Windows is vulnerable to SSRF. An UNC path such as \\attacker.com Fixed in 1.1.0. |
| high | PYSEC-2026-1472 | `requirements.txt:15` | not reachable | jinja2 3.1.4: Jinja has a sandbox breakout through malicious filenames Fixed in 3.1.5. |
| high | PYSEC-2026-1475 | `requirements.txt:15` | not reachable | jinja2 3.1.4: Jinja has a sandbox breakout through indirect reference to format method Fixed in 3.1.5. |
| medium | PYSEC-2026-1471 | `requirements.txt:15` | not reachable | jinja2 3.1.4: Jinja2 vulnerable to sandbox breakout through attr filter selecting format method Fixed in 3.1.6. |

</details>