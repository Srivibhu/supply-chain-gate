"""Load and validate .scgate.yml. Unknown keys are errors, so a typo can't silently weaken the gate."""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from .models import Severity

SCANNERS = ("semgrep", "flow", "bandit", "authz", "secrets", "iac", "deps")
VERDICTS = ("reachable", "possible", "unknown", "not_reachable")


class ConfigError(ValueError):
    pass


@dataclass
class Waiver:
    rule: str
    path: str
    reason: str
    expires: date

    def matches(self, rule_id: str, path: str, today: date) -> bool:
        return (today <= self.expires and fnmatch.fnmatchcase(rule_id, self.rule)
                and fnmatch.fnmatchcase(path, self.path))


@dataclass
class Config:
    scanners: list[str] = field(default_factory=lambda: list(SCANNERS))
    block_severity: Severity = Severity.HIGH
    block_reach: list[str] = field(default_factory=lambda: ["reachable"])
    only_new: bool = True
    exclude: list[str] = field(default_factory=lambda: [
        "tests/*", "*/tests/*", "test/*", "*/test/*", "test_*.py", "*/test_*.py", "docs/*", "examples/*",
        "*.test.[jt]s*", "*.spec.[jt]s*", "*/__tests__/*", "*_test.go",
        ".venv/*", "*/.venv/*", "*/site-packages/*"])
    waivers: list[Waiver] = field(default_factory=list)

    def excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatchcase(path, pat) for pat in self.exclude)


def load(path: Path | None) -> Config:
    if path is None or not path.exists():
        return Config()
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{path.name}: not valid YAML: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError("top level must be a mapping")
    known = {"scanners", "block_severity", "block_reach", "only_new", "exclude", "waivers"}
    if extra := set(raw) - known:
        raise ConfigError(f"unknown keys: {sorted(extra)}")
    cfg = Config()
    if "scanners" in raw:
        if bad := set(raw["scanners"]) - set(SCANNERS):
            raise ConfigError(f"unknown scanners: {sorted(bad)}")
        cfg.scanners = list(raw["scanners"])
    if "block_severity" in raw:
        try:
            cfg.block_severity = Severity.parse(raw["block_severity"])
        except KeyError as e:
            raise ConfigError(f"unknown severity: {raw['block_severity']}") from e
    if "block_reach" in raw:
        if bad := set(raw["block_reach"]) - set(VERDICTS):
            raise ConfigError(f"unknown reach verdicts: {sorted(bad)}")
        cfg.block_reach = list(raw["block_reach"])
    if "only_new" in raw:
        if not isinstance(raw["only_new"], bool):
            raise ConfigError("only_new must be true or false")
        cfg.only_new = raw["only_new"]
    if "exclude" in raw:
        cfg.exclude = [str(x) for x in raw["exclude"]]
    for w in raw.get("waivers", []):
        if set(w) != {"rule", "path", "reason", "expires"}:
            raise ConfigError("each waiver needs exactly: rule, path, reason, expires")
        if not str(w["reason"]).strip():
            raise ConfigError("waiver reason must not be empty")
        exp = w["expires"]
        if not isinstance(exp, date):
            raise ConfigError("waiver expires must be a date such as 2027-01-31")
        cfg.waivers.append(Waiver(str(w["rule"]), str(w["path"]), str(w["reason"]), exp))
    return cfg
