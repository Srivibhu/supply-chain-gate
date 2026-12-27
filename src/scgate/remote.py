"""Get a public GitHub repository to scan. Its code is only read, never run."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

LINK = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?"
                  r"(?:/.*|[?#].*)?")


class BadLink(ValueError):
    pass


def parse(link: str) -> str:
    """'owner/name' from a pasted GitHub link."""
    m = LINK.fullmatch(link.strip())
    if not m or m[2] in (".", ".."):
        raise BadLink("Paste a link like https://github.com/owner/name")
    return f"{m[1]}/{m[2]}"


def clone(name: str, dest: Path) -> str:
    """Copy the newest version into dest and return its commit."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    # links are written as plain files, so none of them can point the scanners at this computer's own files
    cmd = ["git", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "clone", "-q", "--depth", "1",
           "--no-recurse-submodules", "--", f"https://github.com/{name}", str(dest)]
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired as e:
        raise BadLink(f"{name} took more than 5 minutes to download") from e
    if r.returncode:
        raise BadLink(f"Could not download {name}. Check that it exists and is public.")
    return commit(dest)


def commit(root: Path) -> str:
    r = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def origin(root: Path) -> str:
    r = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True, text=True)
    try:
        return parse(r.stdout.strip().replace("git@github.com:", "github.com/"))
    except BadLink:
        return ""
