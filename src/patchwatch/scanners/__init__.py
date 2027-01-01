"""Scanners: each takes a directory and returns findings."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import Finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", "dist", "build", ".next", "vendor"}
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".json", ".yml", ".yaml", ".toml",
    ".env", ".ini", ".cfg", ".conf", ".properties", ".xml", ".sh", ".sql", ".tf", ".tfvars", ".php", ".go",
    ".rb", ".java", ".kt", ".cs", ".rs", ".txt", ".md", ".pem", ".key",
}
TEXT_NAMES = {"Dockerfile", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ecdsa", "id_ed25519"}


class Incomplete(Exception):
    """A scanner that did part of its work: what it found, and what it couldn't check."""

    def __init__(self, findings: list[Finding], why: str) -> None:
        super().__init__(why)
        self.findings = findings


def tree(root: Path) -> Iterator[Path]:
    """Every file under root, never entering dependencies or builds and never following a symlink.

    The code being scanned is untrusted: a link to /etc/passwd or to a runner's home directory
    must not end up quoted in a report.
    """
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            p = Path(folder) / name
            if not p.is_symlink() and p.is_file():
                yield p


def walk(root: Path) -> Iterator[Path]:
    """Source and configuration files under root, up to 1 MB each."""
    for p in tree(root):
        if (p.suffix in TEXT_SUFFIXES or p.name.startswith(".env") or p.name in TEXT_NAMES) and p.stat().st_size <= 1_000_000:
            yield p


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()
