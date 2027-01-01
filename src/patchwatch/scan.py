"""Runs every scanner over a directory and merges the results."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from .models import Finding
from .scanners import Incomplete, ai, deps, secrets, semgrep

Scanner = Callable[[Path], list[Finding]]
SCANNERS: dict[str, Scanner] = {"semgrep": semgrep.scan, "secrets": secrets.scan, "ai": ai.scan, "deps": deps.scan}


@dataclass
class ScanResult:
    findings: list[Finding]
    skipped: dict[str, str] = field(default_factory=dict)  # scanner -> why it failed, or what it couldn't check
    completed: list[str] = field(default_factory=list)     # scanners that checked everything they should


def run(root: Path, only: list[str] | None = None) -> ScanResult:
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")
    findings: list[Finding] = []
    skipped: dict[str, str] = {}
    completed: list[str] = []
    for name, fn in SCANNERS.items():
        if only and name not in only:
            continue
        try:
            findings += fn(root)
            completed.append(name)
        except Incomplete as e:
            findings += e.findings
            skipped[name] = str(e)[:300]
        except Exception as e:  # noqa: BLE001 - one scanner failing shouldn't hide the others
            skipped[name] = f"{type(e).__name__}: {e}"[:300]
    # Any scanner can quote a line that also holds a credential, so every snippet is masked here.
    findings = [replace(f, snippet=secrets.redact(f.snippet)) for f in findings]
    # Two scanners can report the same line for the same reason; keep one per fingerprint.
    unique: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda f: (-f.severity, f.path, f.line)):
        unique.setdefault(f.fingerprint, f)
    return ScanResult(sorted(unique.values(), key=lambda f: (-f.severity, f.path, f.line)), skipped, completed)
