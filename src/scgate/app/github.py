"""The few GitHub REST calls the app needs."""
from __future__ import annotations

import base64
import time

import httpx
import jwt

from ..models import Severity
from ..report import MARKER

API = "https://api.github.com"


class GitHub:
    def __init__(self, app_id: str, private_key: str, client: httpx.Client | None = None):
        self.app_id, self.key = app_id, private_key
        self.http = client or httpx.Client(base_url=API, timeout=20)

    def app_jwt(self, now: float | None = None) -> str:
        now = int(now or time.time())
        # backdated a minute for clock drift; GitHub allows at most ten minutes of life
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.app_id}, self.key, algorithm="RS256")

    def installation_token(self, installation: int, repo_id: int) -> str:
        r = self.http.post(f"/app/installations/{installation}/access_tokens",
                           headers={"Authorization": f"Bearer {self.app_jwt()}"},
                           json={"repository_ids": [repo_id],       # one repo, only the rights a scan needs
                                 "permissions": {"contents": "read", "checks": "write", "pull_requests": "write"}})
        r.raise_for_status()
        return r.json()["token"]

    def _call(self, token: str, method: str, url: str, **kw):
        r = self.http.request(method, url, headers={"Authorization": f"Bearer {token}",
                                                    "Accept": "application/vnd.github+json"}, **kw)
        r.raise_for_status()
        return r.json()

    def start_check(self, token: str, repo: str, sha: str) -> int:
        return self._call(token, "POST", f"/repos/{repo}/check-runs",
                          json={"name": "supply-chain-gate", "head_sha": sha, "status": "in_progress"})["id"]

    def finish_check(self, token: str, repo: str, check: int, conclusion: str, title: str, summary: str,
                     findings=()) -> None:
        level = {Severity.CRITICAL: "failure", Severity.HIGH: "failure", Severity.MEDIUM: "warning"}
        notes = [{"path": f.path, "start_line": f.line, "end_line": f.line, "title": f.rule_id[:250],
                  "annotation_level": level.get(f.severity, "notice"), "message": f.message[:2000]}
                 for f in findings]
        url = f"/repos/{repo}/check-runs/{check}"
        batches = [notes[i:i + 50] for i in range(0, len(notes), 50)] or [[]]   # GitHub takes 50 per request
        for i, batch in enumerate(batches):
            body = {"output": {"title": title, "summary": summary, "annotations": batch}}
            if i == len(batches) - 1:
                body |= {"status": "completed", "conclusion": conclusion}
            self._call(token, "PATCH", url, json=body)

    def upsert_comment(self, token: str, repo: str, pr: int, body: str, app_slug: str) -> None:
        """Edit the gate's own comment, so a busy pull request has one, not twenty."""
        for page in range(1, 11):
            got = self._call(token, "GET", f"/repos/{repo}/issues/{pr}/comments",
                             params={"per_page": 100, "page": page})
            for c in got:
                if c["body"].startswith(MARKER) and c["user"]["login"] == f"{app_slug}[bot]":
                    self._call(token, "PATCH", f"/repos/{repo}/issues/comments/{c['id']}", json={"body": body})
                    return
            if len(got) < 100:
                break
        self._call(token, "POST", f"/repos/{repo}/issues/{pr}/comments", json={"body": body})


def clone_auth(token: str) -> dict[str, str]:
    """Pass the token through git's environment config: not in the URL, .git/config or the process list."""
    value = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {value}", "GIT_TERMINAL_PROMPT": "0"}
