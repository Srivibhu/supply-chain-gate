"""scgate serve: paste a GitHub link, wait, read the dashboard. Listens on this computer only."""
from __future__ import annotations

import json
import re
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import remote
from ..config import Config
from ..gate import decide
from ..runner import scan
from . import page


class Jobs:
    """One scan at a time. Finished dashboards stay on disk."""

    def __init__(self, cache: Path, advisory_db: list[Path] | None):
        self.cache, self.advisory_db = cache, advisory_db
        self.folder = cache / "reports"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.busy = threading.Lock()
        self.now: dict[str, dict] = {}

    def start(self, link: str) -> dict:
        name = remote.parse(link)
        if not self.busy.acquire(blocking=False):
            raise remote.BadLink("Another scan is running. Wait for it to finish.")
        job = {"id": uuid.uuid4().hex, "repo": name, "step": "download", "done": False, "error": ""}
        self.now = {job["id"]: job}
        threading.Thread(target=self._run, args=(job,), daemon=True).start()
        return job

    def _run(self, job: dict) -> None:
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "repo"
                commit = remote.clone(job["repo"], root)
                cfg = Config()                      # never the project's own settings: it could switch checks off
                r = scan(root, cfg, self.cache, self.advisory_db, lambda s: job.update(step=s))
                job["step"] = "report"
                d = decide(r.findings, None, cfg, errors=r.errors)
                text = page.html(d, repo=job["repo"], link=f"https://github.com/{job['repo']}", commit=commit, root=root,
                                 scanners=r.stats["scanners"])
                (self.folder / f"{job['id']}.html").write_text(text)
                (self.folder / f"{job['id']}.json").write_text(json.dumps({
                    "id": job["id"], "repo": job["repo"], "commit": commit[:7], "block": len(d.blocking),
                    "review": len(d.advisory), "failed": len(d.errors)}))
        except Exception as e:  # noqa: BLE001 - shown to the person waiting
            job["error"] = str(e)[:300] or type(e).__name__
        finally:
            job["done"] = True
            self.busy.release()

    def past(self) -> list[dict]:
        files = sorted(self.folder.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        return [json.loads(p.read_text()) for p in files[:30]]


def handler(jobs: Jobs, hosts: set[str]) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def send(self, status: int, body: str, kind: str = "application/json") -> None:
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(raw)

        def ours(self) -> bool:
            """Refuse other websites: they can reach this port through the browser, or by pointing a domain at it."""
            origin = self.headers.get("Origin")
            if self.headers.get("Host") in hosts and (origin is None or origin.removeprefix("http://") in hosts):
                return True
            self.send(403, json.dumps({"error": "Open this page from localhost."}))
            return False

        def do_GET(self) -> None:
            if not self.ours():
                return
            if self.path == "/":
                return self.send(200, page.fill("start", {}), "text/html")
            if self.path == "/api/past":
                return self.send(200, json.dumps(jobs.past()))
            if m := re.fullmatch(r"/api/scan/([0-9a-f]{32})", self.path):
                job = jobs.now.get(m[1])
                return self.send(200 if job else 404, json.dumps(job or {"error": "No such scan."}))
            if (m := re.fullmatch(r"/report/([0-9a-f]{32})", self.path)) and (jobs.folder / f"{m[1]}.html").is_file():
                return self.send(200, (jobs.folder / f"{m[1]}.html").read_text(), "text/html")
            self.send(404, json.dumps({"error": "Not found."}))

        def do_POST(self) -> None:
            if not self.ours():
                return
            size = int(self.headers.get("Content-Length") or 0)
            if self.path != "/api/scan" or self.headers.get("Content-Type") != "application/json" or size > 2000:
                return self.send(400, json.dumps({"error": "Bad request."}))
            try:
                link = str(json.loads(self.rfile.read(size))["link"])
                self.send(202, json.dumps(jobs.start(link)))
            except (remote.BadLink, ValueError, KeyError, TypeError) as e:
                self.send(400, json.dumps({"error": str(e) if isinstance(e, remote.BadLink) else "Bad request."}))
    return Handler


def make(port: int, cache: Path, advisory_db: list[Path] | None = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    real = server.server_address[1]
    server.RequestHandlerClass = handler(Jobs(cache, advisory_db), {f"127.0.0.1:{real}", f"localhost:{real}"})
    return server


def run(port: int, cache: Path, advisory_db: list[Path] | None = None) -> None:
    server = make(port, cache, advisory_db)
    print(f"Open http://localhost:{port} and paste a GitHub link. Ctrl+C stops it.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
