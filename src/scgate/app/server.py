"""Webhook receiver. Run with: uvicorn scgate.app.server:from_env --factory"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import subprocess
import tempfile
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from ..config import ConfigError, load
from ..gate import decide
from ..report import markdown
from ..runner import scan
from .github import GitHub, clone_auth

log = logging.getLogger("scgate")
MAX_BODY = 5 * 1024 * 1024
ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[\w.-]+/[\w.-]+")


def verify(secret: str, body: bytes, header: str | None) -> bool:
    want = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), (header or "").encode())


def checkout(repo: str, sha: str, token: str, dest: Path, base_url: str = "https://github.com") -> None:
    """Fetch one commit. No hooks, submodules, LFS or symlinks, so the checkout can't run or escape."""
    if not SHA.fullmatch(sha) or not REPO.fullmatch(repo):
        raise ValueError("bad repo or sha")
    dest.mkdir(parents=True)
    env = {"PATH": os.environ["PATH"], "HOME": str(dest.parent), "GIT_LFS_SKIP_SMUDGE": "1", **clone_auth(token)}
    env |= {k: v for k, v in os.environ.items() if k.lower().endswith("_proxy") or k.startswith(("SSL_", "GIT_SSL"))}
    for args in (["init", "-q"], ["config", "core.symlinks", "false"], ["config", "core.hooksPath", "/dev/null"],
                 ["fetch", "-q", "--depth", "1", "--no-recurse-submodules", f"{base_url}/{repo}.git", sha],
                 ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", *args], cwd=dest, env=env, check=True, capture_output=True, timeout=300)


def process(gh: GitHub, event: dict, slug: str, cache: Path, advisory_db: list[Path] | None,
            fetch=checkout, scanner=scan) -> str:
    """Scan one pull request and report. Every exit path completes the check run."""
    pr, repo = event["pull_request"], event["repository"]["full_name"]
    head, base = pr["head"]["sha"], pr["base"]["sha"]
    token = gh.installation_token(event["installation"]["id"], event["repository"]["id"])
    check = gh.start_check(token, repo, head)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            h, b = Path(tmp) / "head", Path(tmp) / "base"
            fetch(repo, head, token, h)          # fork commits are reachable through the base repo
            fetch(repo, base, token, b)
            # policy comes from the BASE branch: a pull request can't loosen the rules that judge it
            try:
                cfg = load(b / ".scgate.yml")
            except ConfigError as e:
                gh.finish_check(token, repo, check, "failure", "Bad .scgate.yml on the base branch", str(e))
                return "failure"
            rh, rb = scanner(h, cfg, cache, advisory_db), scanner(b, cfg, cache, advisory_db)
        d = decide(rh.findings, rb.findings, cfg, errors=rh.errors + [f"base: {e}" for e in rb.errors])
        body, conclusion = markdown(d), "success" if d.passed else "failure"
        gh.finish_check(token, repo, check, conclusion, f"{len(d.blocking)} blocking", body,
                        d.blocking + d.advisory)
        gh.upsert_comment(token, repo, pr["number"], body, slug)
        return conclusion
    except Exception as e:
        log.exception("scan failed for %s#%s", repo, pr["number"])
        gh.finish_check(token, repo, check, "failure", "The gate could not finish",
                        f"Internal error ({type(e).__name__}). The gate fails closed.")
        return "error"


def create_app(secret: str, handle, workers: int = 2) -> FastAPI:
    if len(secret) < 20:
        raise ValueError("webhook secret must be at least 20 characters")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    pool = ThreadPoolExecutor(workers)
    seen: OrderedDict[str, None] = OrderedDict()

    @app.get("/healthz")
    def health():
        return {"ok": True}

    @app.post("/webhook", status_code=202)
    async def webhook(request: Request):
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                raise HTTPException(413)
        if not verify(secret, body, request.headers.get("x-hub-signature-256")):
            raise HTTPException(401)
        if request.headers.get("x-github-event") != "pull_request":
            return {"status": "ignored"}
        try:
            event = json.loads(body)
            wanted = event["action"] in ACTIONS and not event["pull_request"].get("draft")
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise HTTPException(400) from e
        if not wanted:
            return {"status": "ignored"}
        delivery = request.headers.get("x-github-delivery", "")
        if delivery in seen:
            return {"status": "duplicate"}
        seen[delivery] = None
        if len(seen) > 5000:
            seen.popitem(last=False)
        pool.submit(handle, event)               # answer now: GitHub gives up after ten seconds
        return {"status": "queued"}

    return app


def from_env() -> FastAPI:
    e = os.environ
    gh = GitHub(e["GATE_APP_ID"], Path(e["GATE_PRIVATE_KEY_FILE"]).read_text())
    db = [Path(p) for p in e.get("GATE_ADVISORY_DB", "").split(":") if p] or None
    cache = Path(e.get("GATE_CACHE", "/var/cache/scgate"))
    return create_app(e["GATE_WEBHOOK_SECRET"], lambda ev: process(gh, ev, e["GATE_APP_SLUG"], cache, db))
