"""Scanners: each takes a directory and returns findings."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}
TEXT_SUFFIXES = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".yml", ".yaml", ".toml",
    ".env", ".ini", ".cfg", ".sh", ".tf", ".php", ".go", ".rb", ".java", ".txt", ".md",
}


def walk(root: Path) -> Iterator[Path]:
    """Source files under root, skipping dependencies, builds and anything over 1 MB."""
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if not p.is_file() or p.stat().st_size > 1_000_000:
            continue
        if p.suffix in TEXT_SUFFIXES or p.name.startswith(".env") or p.name == "Dockerfile":
            yield p


def rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()
