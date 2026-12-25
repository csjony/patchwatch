"""Checks declared dependencies against the package registries and OSV.

- A package that doesn't exist on PyPI or npm is the signature of a hallucinated name.
- A package first published in the last 30 days deserves a look before it's trusted:
  that's how squatted names usually appear.
- Pinned versions are checked against OSV.dev for known vulnerabilities.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from ..models import Finding, Severity
from . import SKIP_DIRS, rel

GHSA_SEVERITY = {"LOW": Severity.LOW, "MODERATE": Severity.MEDIUM, "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}
NEW_PACKAGE_DAYS = 30


@dataclass(frozen=True)
class Dep:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    version: str | None
    path: str
    line: int


def _files(root: Path, pattern: str) -> list[Path]:
    return [p for p in sorted(root.rglob(pattern)) if not any(s in SKIP_DIRS for s in p.relative_to(root).parts)]


def declared(root: Path) -> list[Dep]:
    deps: list[Dep] = []
    for req in _files(root, "requirements*.txt"):
        for n, line in enumerate(req.read_text(errors="ignore").splitlines(), 1):
            line = line.split("#")[0].strip()
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==\s*([\w.]+))?", line)
            if m and not line.startswith("-"):
                deps.append(Dep("PyPI", m.group(1), m.group(3), rel(root, req), n))
    for pp in _files(root, "pyproject.toml"):
        text = pp.read_text()
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            continue
        for spec in data.get("project", {}).get("dependencies", []):
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==\s*([\w.]+))?", spec)
            if m:
                deps.append(Dep("PyPI", m.group(1), m.group(3), rel(root, pp), _line_of(text, spec)))
    for pj in _files(root, "package.json"):
        text = pj.read_text()
        data = json.loads(text)
        for section in ("dependencies", "devDependencies"):
            for name, spec in data.get(section, {}).items():
                version = spec if re.fullmatch(r"\d+\.\d+\.\d+", spec) else None
                deps.append(Dep("npm", name, version, rel(root, pj), _line_of(text, f'"{name}"')))
    return deps


def _line_of(text: str, needle: str) -> int:
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return 1


def registry_url(dep: Dep) -> str:
    if dep.ecosystem == "PyPI":
        return f"https://pypi.org/pypi/{dep.name}/json"
    return f"https://registry.npmjs.org/{dep.name.replace('/', '%2F')}"


def first_published(dep: Dep, data: dict[str, Any]) -> dt.datetime | None:
    if dep.ecosystem == "npm":
        created = (data.get("time") or {}).get("created")
        return dt.datetime.fromisoformat(created.replace("Z", "+00:00")) if created else None
    times = [
        dt.datetime.fromisoformat(f["upload_time_iso_8601"].replace("Z", "+00:00"))
        for files in (data.get("releases") or {}).values()
        for f in files
    ]
    return min(times) if times else None


def scan(root: Path, client: httpx.Client | None = None, now: dt.datetime | None = None) -> list[Finding]:
    deps = declared(root)
    if not deps:
        return []
    own = client is None
    client = client or httpx.Client(timeout=15, headers={"user-agent": "patchwatch"})
    now = now or dt.datetime.now(dt.UTC)
    out: list[Finding] = []
    try:
        for dep in deps:
            r = client.get(registry_url(dep))
            snippet = f"{dep.name}{'==' + dep.version if dep.version else ''}"
            if r.status_code == 404:
                out.append(Finding(
                    "dependency.not-on-registry", "deps", Severity.CRITICAL,
                    f"`{dep.name}` doesn't exist on {dep.ecosystem}", dep.path, dep.line, snippet,
                    f"No package called `{dep.name}` is published on {dep.ecosystem}. It's probably a name the "
                    "assistant made up; anyone could register it and their code would run on install.",
                    "Find the real package that provides this functionality and depend on it instead.",
                    "CWE-1357", ["supply-chain", "ai"]))
                continue
            r.raise_for_status()
            first = first_published(dep, r.json())
            if first and (now - first).days < NEW_PACKAGE_DAYS:
                out.append(Finding(
                    "dependency.brand-new", "deps", Severity.MEDIUM,
                    f"`{dep.name}` was first published {(now - first).days} days ago", dep.path, dep.line, snippet,
                    "Squatted and malicious packages are usually new. Check who publishes it before trusting it.",
                    "Read the package's source and maintainers, or pick an established alternative.",
                    "CWE-1357", ["supply-chain"]))
        try:
            out += _osv(client, [d for d in deps if d.version])
        except httpx.HTTPError as e:
            # The registry checks above still stand; say the vulnerability lookup didn't run.
            print(f"warning: OSV lookup skipped: {e}", file=sys.stderr)
    finally:
        if own:
            client.close()
    return out


def _osv(client: httpx.Client, deps: list[Dep]) -> list[Finding]:
    if not deps:
        return []
    queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in deps]
    r = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
    r.raise_for_status()
    out = []
    for dep, result in zip(deps, r.json().get("results", []), strict=False):
        for v in result.get("vulns", []):
            detail = client.get(f"https://api.osv.dev/v1/vulns/{v['id']}").json()
            sev = GHSA_SEVERITY.get(str(detail.get("database_specific", {}).get("severity", "")).upper(), Severity.HIGH)
            fixed = [e["fixed"] for a in detail.get("affected", []) for rg in a.get("ranges", [])
                     for e in rg.get("events", []) if "fixed" in e]
            out.append(Finding(
                f"dependency.{v['id']}", "deps", sev,
                f"{dep.name} {dep.version}: {detail.get('summary') or v['id']}", dep.path, dep.line,
                f"{dep.name}=={dep.version}", f"{v['id']} affects {dep.name} {dep.version}.",
                f"Upgrade to {fixed[-1]} or later." if fixed else "No fixed version is listed yet; see the advisory.",
                ", ".join(a for a in detail.get("aliases", []) if a.startswith("CVE")) or v["id"],
                ["dependency"]))
    return out
