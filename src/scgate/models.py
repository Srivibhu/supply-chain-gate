"""The one record every scanner produces. The gate and reports only ever see Findings."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum, StrEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        aliases = {"WARNING": "MEDIUM", "ERROR": "HIGH", "MODERATE": "MEDIUM", "INFORMATIONAL": "INFO"}
        name = str(value).strip().upper()
        return cls[aliases.get(name, name)]


class Reach(StrEnum):
    REACHABLE = "reachable"          # a path of resolved references exists
    POSSIBLE = "possible"            # a path exists only through a dynamically dispatched call
    NOT_REACHABLE = "not_reachable"  # affected symbols known, no path of either kind
    UNKNOWN = "unknown"              # no symbol data, or no source to analyse


@dataclass
class Finding:
    scanner: str              # semgrep | secrets | iac | deps | zap
    rule_id: str
    severity: Severity
    message: str
    path: str                 # repo-relative, forward slashes
    line: int = 1
    snippet: str = ""         # normalised source line; never a raw secret
    reach: Reach | None = None
    trace: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    occurrence: int = 0       # nth identical finding in a file

    @property
    def fingerprint(self) -> str:
        """Stable when code moves up or down a file: the line number is left out on purpose."""
        key = "\0".join([self.scanner, self.rule_id, self.path, " ".join(self.snippet.split()),
                         str(self.occurrence)])
        return hashlib.sha256(key.encode()).hexdigest()[:20]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        d = {k: v for k, v in d.items() if k != "fingerprint"}
        d["severity"] = Severity.parse(d["severity"])
        d["reach"] = Reach(d["reach"]) if d.get("reach") else None
        return cls(**d)


def number_occurrences(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, int] = {}
    for f in sorted(findings, key=lambda f: (f.path, f.line, f.rule_id)):
        key = (f.scanner, f.rule_id, f.path, " ".join(f.snippet.split()))
        f.occurrence = seen.get(key, 0)
        seen[key] = f.occurrence + 1
    return findings
