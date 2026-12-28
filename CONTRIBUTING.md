# Contributing

```bash
pip install -e '.[app,dev]' && pytest -q && ruff check src tests
```

**False alarm or missed bug?** Open an issue with the smallest code that shows it. That is the most useful thing you can send.

**New dangerous call:** add it to `SINKS` in `src/scgate/scan/flow.py`, then add one case to `BAD` and one to `GOOD` in
`tests/test_flow.py`. Every rule needs an example it must stay quiet on.

**New JavaScript or Go rule:** add it under `rules/` with a test file beside it, then run `semgrep --test rules`.

Check that `python bench/owasp.py` does not get worse. Tune on `--split dev`; leave the held-out half for the final score.
