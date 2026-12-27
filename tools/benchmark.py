"""Run the dependency scanner over public repositories and write one row per advisory.

  python tools/benchmark.py repos.txt --db ../pypa-db --db ../ghsa-db --out bench/
"""
import argparse
import csv
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from scgate.config import Config  # noqa: E402
from scgate.deps import scan as deps_scan  # noqa: E402
from scgate.deps.advisories import open_local  # noqa: E402
from scgate.deps.symbols import SymbolSource  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("repos", type=Path)
p.add_argument("--db", type=Path, action="append", required=True)
p.add_argument("--out", type=Path, default=Path("bench"))
p.add_argument("--cache", type=Path, default=Path.home() / ".cache/scgate")
a = p.parse_args()
a.out.mkdir(exist_ok=True)
curated = Path(__file__).parents[1] / "src/scgate/deps/symbols.yaml"

db = open_local(a.db)
for line in a.repos.read_text().split():
    out = a.out / f"{line.replace('/', '__')}.json"
    if out.exists():
        continue
    started = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        try:
            subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{line}", f"{tmp}/r"],
                           check=True, timeout=300, capture_output=True)
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=f"{tmp}/r", capture_output=True, text=True,
                                 check=True).stdout.strip()
            found, stats = deps_scan.scan(Path(tmp) / "r", db, SymbolSource(curated, a.cache / "symbols"),
                                          a.cache / "wheels", Config().excluded)
        except Exception as e:  # noqa: BLE001 - one bad repository must not end the run
            print(line, "FAILED", type(e).__name__, str(e)[:200], flush=True)
            continue
    stats["unpinned"] = len(stats["unpinned"])
    out.write_text(json.dumps({"repo": line, "sha": sha, "seconds": round(time.time() - started), "stats": stats,
                               "findings": [f.to_dict() for f in found]}, indent=1))
    print(line, stats["pins"], dict(Counter(f.reach.value for f in found)), round(time.time() - started), "s", flush=True)

rows = [json.loads(f.read_text()) for f in sorted(a.out.glob("*.json"))]
with open(a.out / "summary.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["repo", "commit", "pins", "advisories", "reachable", "possible", "unknown", "not_reachable", "seconds"])
    for r in rows:
        c = Counter(f["reach"] for f in r["findings"])
        w.writerow([r["repo"], r["sha"][:10], r["stats"]["pins"], len(r["findings"]), c["reachable"], c["possible"],
                    c["unknown"], c["not_reachable"], r["seconds"]])
with open(a.out / "review.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["repo", "package", "version", "advisory", "severity", "verdict", "reason", "path", "your_verdict", "notes"])
    for r in rows:
        for f in r["findings"]:
            w.writerow([r["repo"], f["extra"]["package"], f["extra"]["version"], f["rule_id"], f["severity"], f["reach"],
                        f["extra"]["reason"], " | ".join(f["trace"]), "", ""])
