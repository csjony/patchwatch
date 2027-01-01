"""Runs Semgrep with Patchwatch's rules for code assistants' common mistakes."""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path
from typing import Any

from ..models import Finding, Severity
from .secrets import redact


def rules_dir() -> Path:
    here = Path(__file__).resolve().parents[3] / "rules"   # a source checkout
    if here.is_dir():
        return here
    return Path(str(resources.files("patchwatch") / "rules"))  # an installed wheel


def binary() -> str | None:
    # Also look next to this Python, for a virtualenv that isn't on PATH.
    return shutil.which("semgrep") or shutil.which("semgrep", path=str(Path(sys.executable).parent))


def available() -> bool:
    return binary() is not None


def scan(root: Path) -> list[Finding]:
    exe = binary()
    if exe is None:
        raise RuntimeError("semgrep is not installed: pip install 'patchwatch[scan]'")
    proc = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [exe, "scan", "--config", str(rules_dir()), "--json", "--metrics=off",
         "--disable-version-check", "--quiet", str(root)],
        capture_output=True, text=True, timeout=600, check=False,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed ({proc.returncode}): {proc.stderr[-500:]}")
    return parse(json.loads(proc.stdout), root)


def parse(report: dict[str, Any], root: Path) -> list[Finding]:
    out = []
    for r in report.get("results", []):
        extra = r["extra"]
        meta = extra.get("metadata", {})
        path = Path(r["path"])
        with contextlib.suppress(ValueError):  # keep the path as given if it's outside root
            path = path.resolve().relative_to(root.resolve())
        out.append(Finding(
            rule_id=_rule_id(r["check_id"]),
            scanner="semgrep",
            severity=Severity.parse(extra.get("severity", "WARNING")),
            title=meta.get("title", extra.get("message", "")[:80]),
            path=path.as_posix(),
            line=r["start"]["line"],
            snippet=_source_line(root, path, r["start"]["line"]),
            message=extra.get("message", ""),
            fix=meta.get("fix", ""),
            cwe=str(meta.get("cwe", "")),
            tags=["code"],
        ))
    return out


def _rule_id(check_id: str) -> str:
    """Semgrep prefixes a rule id with the path of its file; keep only the id itself."""
    m = re.search(r"((?:py|js)\.[A-Za-z0-9-]+)$", check_id)
    return m.group(1) if m else check_id


def _source_line(root: Path, path: Path, line: int) -> str:
    # Read the line from the file: Semgrep's own "lines" field needs a Semgrep login.
    try:
        lines = (root / path).read_text(errors="ignore").splitlines()
    except OSError:
        return ""
    # Masked before it's cut to length, so a credential can't survive as half of itself.
    return redact(lines[line - 1]).strip()[:200] if 0 < line <= len(lines) else ""
