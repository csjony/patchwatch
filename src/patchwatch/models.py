"""The finding every scanner produces, and the severities they share."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        aliases = {"info": "LOW", "warning": "MEDIUM", "error": "HIGH"}
        name = aliases.get(value.lower(), value.upper())
        return cls[name]

    @property
    def label(self) -> str:
        return self.name.lower()


# Days a team has to fix a finding before it's overdue.
SLA_DAYS = {Severity.CRITICAL: 3, Severity.HIGH: 14, Severity.MEDIUM: 45, Severity.LOW: 90}


@dataclass
class Finding:
    rule_id: str
    scanner: str
    severity: Severity
    title: str
    path: str
    line: int
    snippet: str
    message: str
    fix: str = ""
    cwe: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stable across scans: the rule, the file and the code itself, not the line number.

        Lines move when code is added above a finding; the fingerprint shouldn't, or every
        edit would close one finding and open a "new" one.
        """
        code = re.sub(r"\s+", " ", self.snippet).strip()
        raw = f"{self.rule_id}\x00{self.path}\x00{code}"
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Finding:
        d = {k: v for k, v in d.items() if k != "fingerprint"}
        d["severity"] = Severity.parse(d["severity"])
        return cls(**d)
