"""The decision: which findings block, which are only shown, and why."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from .config import Config
from .models import Finding, Reach, Severity


@dataclass
class Decision:
    blocking: list[Finding] = field(default_factory=list)
    advisory: list[Finding] = field(default_factory=list)      # shown, does not block
    suppressed: list[Finding] = field(default_factory=list)    # advisories proved not reachable
    existing: list[Finding] = field(default_factory=list)      # already on the base branch
    waived: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.blocking and not self.errors


def decide(head: list[Finding], base: list[Finding] | None, cfg: Config, today: date | None = None,
           errors: list[str] | None = None) -> Decision:
    today = today or date.today()
    known = {f.fingerprint: f for f in base or []}
    d = Decision(errors=list(errors or []))
    for f in sorted(head, key=lambda f: (-f.severity, f.path, f.line, f.rule_id)):
        old = known.get(f.fingerprint)
        became_reachable = (old is not None and f.reach == Reach.REACHABLE and old.reach != Reach.REACHABLE)
        if any(w.matches(f.rule_id, f.path, today) for w in cfg.waivers):
            d.waived.append(f)
        elif f.reach == Reach.NOT_REACHABLE and "not_reachable" not in cfg.block_reach:
            d.suppressed.append(f)
        elif cfg.only_new and old is not None and not became_reachable:
            d.existing.append(f)
        elif f.severity >= cfg.block_severity and (f.reach is None or f.reach.value in cfg.block_reach):
            d.blocking.append(f)
        elif f.severity > Severity.INFO:
            d.advisory.append(f)
    return d
