"""Runs every scanner over a directory and merges the results."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding
from .scanners import ai, deps, secrets, semgrep

Scanner = Callable[[Path], list[Finding]]
SCANNERS: dict[str, Scanner] = {"semgrep": semgrep.scan, "secrets": secrets.scan, "ai": ai.scan, "deps": deps.scan}


@dataclass
class ScanResult:
    findings: list[Finding]
    skipped: dict[str, str] = field(default_factory=dict)  # scanner -> why


def run(root: Path, only: list[str] | None = None) -> ScanResult:
    findings: list[Finding] = []
    skipped: dict[str, str] = {}
    for name, fn in SCANNERS.items():
        if only and name not in only:
            continue
        try:
            findings += fn(root)
        except Exception as e:  # noqa: BLE001 - one scanner failing shouldn't hide the others
            skipped[name] = f"{type(e).__name__}: {e}"[:300]
    # Two scanners can report the same line for the same reason; keep one per fingerprint.
    unique: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda f: (-f.severity, f.path, f.line)):
        unique.setdefault(f.fingerprint, f)
    return ScanResult(sorted(unique.values(), key=lambda f: (-f.severity, f.path, f.line)), skipped)
