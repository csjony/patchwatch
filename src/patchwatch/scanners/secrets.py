"""Finds credentials committed to code.

Known token formats are matched exactly; anything assigned to a name like "secret" or
"password" is flagged only if it looks random enough (Shannon entropy), so placeholders
such as "changeme" don't drown out real keys. The secret itself is never stored or shown:
findings keep only a masked form.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from ..models import Finding, Severity
from . import rel, walk

PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("secret.aws-access-key", "AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret.github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("secret.stripe-live-key", "Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("secret.slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("secret.private-key", "Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("secret.jwt", "Signed JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("secret.url-credentials", "Password in a connection URL",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s@'\"]{6,})@[^\s'\"]+")),
]

ASSIGNMENT = re.compile(
    r"""(?ix)\b([a-z0-9_]*(secret|passw(or)?d|api[_-]?key|token|private[_-]?key)[a-z0-9_]*)\s*
        [:=]\s*["']([^"'\s]{12,})["']"""
)
PLACEHOLDER = re.compile(r"(?i)(example|change|your|dummy|placeholder|xxx|<|\$\{|test|fake|sample)")


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def mask(secret: str) -> str:
    return secret[:4] + "…" + f"({len(secret)} chars)"


def redact(line: str) -> str:
    """The line with every credential on it masked, not only the one a finding is about."""
    for rule, _, rx in PATTERNS:
        if rule == "secret.private-key":
            continue  # the header line alone is no secret
        group = 1 if rule == "secret.url-credentials" else 0
        for value in {m.group(group) for m in rx.finditer(line)}:
            if not PLACEHOLDER.search(value):
                line = line.replace(value, mask(value))
    for value in {m.group(4) for m in ASSIGNMENT.finditer(line)}:
        if not PLACEHOLDER.search(value) and "…" not in value and entropy(value) >= 3.5:
            line = line.replace(value, mask(value))
    return line


def scan(root: Path) -> list[Finding]:
    out: list[Finding] = []
    for path in walk(root):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            hit = False
            for rule, name, rx in PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                value = m.group(1) if rx.groups and rule == "secret.url-credentials" else m.group(0)
                if PLACEHOLDER.search(value):
                    continue
                out.append(_finding(root, path, n, line, value, rule, name, Severity.CRITICAL))
                hit = True
                break
            if hit:
                continue
            m = ASSIGNMENT.search(line)
            if m and not PLACEHOLDER.search(m.group(4)) and entropy(m.group(4)) >= 3.5:
                out.append(_finding(root, path, n, line, m.group(4), "secret.generic-high-entropy",
                                    f"Hard-coded value in `{m.group(1)}`", Severity.HIGH))
    return out


def _finding(root: Path, path: Path, n: int, line: str, value: str, rule: str, name: str,
             sev: Severity) -> Finding:
    return Finding(
        rule_id=rule,
        scanner="secrets",
        severity=sev,
        title=f"{name} committed to the repository",
        path=rel(root, path),
        line=n,
        snippet=redact(line.replace(value, mask(value))).strip()[:200],
        message=f"{name} found in source. Anyone with read access to the repository, or its history, can use it.",
        fix="Revoke and rotate the credential, then load it at runtime from a secrets manager or "
            "environment variable. Removing it from the file alone leaves it in git history.",
        cwe="CWE-798",
        tags=["secrets"],
    )
