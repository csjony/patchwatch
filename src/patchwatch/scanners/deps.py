"""Checks declared dependencies against the package registries and OSV.

- A package that doesn't exist on PyPI or npm is the signature of a hallucinated name.
- A package first published in the last 30 days deserves a look before it's trusted:
  that's how squatted names usually appear.
- Exact versions, from pins and from lockfiles (package-lock.json, uv.lock, poetry.lock),
  are checked against OSV.dev for known vulnerabilities, so packages that came in through
  another package are covered too.

Names that don't come from a public registry (git, file, workspace and URL dependencies, or
a private index) aren't looked up there: their names would leak, and "not found" would be wrong.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from ..models import Finding, Severity
from . import Incomplete, rel, tree

GHSA_SEVERITY = {"LOW": Severity.LOW, "MODERATE": Severity.MEDIUM, "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}
NEW_PACKAGE_DAYS = 30


REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===?\s*([\w.!+]+)(?=\s*(?:[;\\]|--|$)))?")
EXACT = re.compile(r"=?v?(\d+\.\d+\.\d+(?:-[\w.]+)?)")
REGISTRY_RANGE = re.compile(r"[\d^~<>=v*x]|latest$|next$")
BATCH = 1000  # the most queries OSV takes in one call


@dataclass(frozen=True)
class Dep:
    ecosystem: str  # "PyPI" or "npm"
    name: str
    version: str | None
    path: str
    line: int
    locked: bool = False  # read from a lockfile, so the project may only have it indirectly


def _requirement(spec: str) -> tuple[str, str | None] | None:
    """Name and pinned version of a PyPI requirement; None for a URL, git or local one."""
    m = REQUIREMENT.match(spec)
    if not m or "@" in spec.split(";")[0]:
        return None
    return m.group(1), m.group(3)


def declared(root: Path) -> list[Dep]:
    deps: list[Dep] = []
    for p in tree(root):
        text = p.read_text(errors="ignore") if p.suffix in {".txt", ".toml", ".json"} or p.name.endswith(".lock") else ""
        where = rel(root, p)
        try:
            if p.match("requirements*.txt"):
                deps += _requirements_txt(text, where)
            elif p.name == "pyproject.toml":
                deps += _pyproject(text, where)
            elif p.name == "package.json":
                deps += _package_json(text, where)
            elif p.name in ("uv.lock", "poetry.lock"):
                deps += _toml_lock(text, where)
            elif p.name == "package-lock.json":
                deps += _package_lock(text, where)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, AttributeError, TypeError):
            continue  # a broken or unusual manifest in one folder shouldn't stop the others
    return deps


def _requirements_txt(text: str, path: str) -> Iterator[Dep]:
    if re.search(r"(?m)^\s*(-i|--index-url|--extra-index-url)\b", text):
        return  # a private index: the names may be the company's own
    for n, line in enumerate(text.splitlines(), 1):
        if req := _requirement(re.sub(r"(^|\s)#.*", "", line).strip()):
            yield Dep("PyPI", *req, path, n)


def _pyproject(text: str, path: str) -> Iterator[Dep]:
    data = tomllib.loads(text)
    project = data.get("project", {})
    groups = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values(),
              *data.get("dependency-groups", {}).values()]
    own = str(project.get("name", "")).lower()
    for spec in (s for g in groups for s in g if isinstance(s, str)):
        req = _requirement(spec)
        if req and req[0].lower() != own:  # an extra may name the project itself
            yield Dep("PyPI", *req, path, _line_of(text, spec))


def _package_json(text: str, path: str) -> Iterator[Dep]:
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in data.get(section, {}).items():
            spec = str(spec).strip()
            if alias := re.match(r"npm:(@?[^@]+)(?:@(.*))?$", spec):
                name, spec = alias.group(1), alias.group(2) or "*"
            if spec and not REGISTRY_RANGE.match(spec):
                continue  # git, file:, workspace:, link: or a URL
            exact = EXACT.fullmatch(spec)
            yield Dep("npm", name, exact.group(1) if exact else None, path, _line_of(text, f'"{name}"'))


def _toml_lock(text: str, path: str) -> Iterator[Dep]:
    for pkg in tomllib.loads(text).get("package", []):
        source = pkg.get("source") or {}
        # uv names PyPI as its registry; Poetry writes a source only for other indexes.
        if source and "pypi.org" not in str(source.get("registry", "")):
            continue
        if pkg.get("version"):
            yield Dep("PyPI", pkg["name"], pkg["version"], path, _line_of(text, f'name = "{pkg["name"]}"'), locked=True)


def _package_lock(text: str, path: str) -> Iterator[Dep]:
    for key, pkg in json.loads(text).get("packages", {}).items():
        resolved = str(pkg.get("resolved", ""))
        if "node_modules/" not in key or pkg.get("link") or not resolved.startswith("https://registry.npmjs.org/"):
            continue
        name = pkg.get("name") or key.rsplit("node_modules/", 1)[1]
        yield Dep("npm", name, pkg.get("version"), path, _line_of(text, f'"{key}"'), locked=True)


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
    client = client or httpx.Client(timeout=15, headers={"user-agent": "patchwatch"},
                                    transport=httpx.HTTPTransport(retries=2))
    now = now or dt.datetime.now(dt.UTC)
    out: list[Finding] = []
    unchecked: list[str] = []
    missing: set[tuple[str, str]] = set()
    try:
        for dep in (d for d in deps if not d.locked):
            try:
                found = _registry(client, dep, now)
            except (httpx.HTTPError, ValueError):
                unchecked.append(dep.name)
                continue
            out += found
            if any(f.rule_id == "dependency.not-on-registry" for f in found):
                missing.add((dep.ecosystem, dep.name))
        try:
            out += _osv(client, [d for d in deps if d.version and (d.ecosystem, d.name) not in missing])
        except (httpx.HTTPError, ValueError) as e:
            raise Incomplete(out, f"known vulnerabilities not checked, OSV.dev didn't answer: {e}") from e
    finally:
        if own:
            client.close()
    if unchecked:
        names = ", ".join(unchecked[:5]) + (f" and {len(unchecked) - 5} more" if len(unchecked) > 5 else "")
        raise Incomplete(out, f"the package registry didn't answer for {names}")
    return out


def _registry(client: httpx.Client, dep: Dep, now: dt.datetime) -> list[Finding]:
    r = client.get(registry_url(dep))
    snippet = f"{dep.name}{'==' + dep.version if dep.version else ''}"
    if r.status_code == 404:
        return [Finding(
            "dependency.not-on-registry", "deps", Severity.CRITICAL,
            f"`{dep.name}` doesn't exist on {dep.ecosystem}", dep.path, dep.line, snippet,
            f"No package called `{dep.name}` is published on {dep.ecosystem}. It's probably a name the "
            "assistant made up; anyone could register it and their code would run on install.",
            "Find the real package that provides this functionality and depend on it instead.",
            "CWE-1357", ["supply-chain", "ai"])]
    r.raise_for_status()
    first = first_published(dep, r.json())
    if first and (now - first).days < NEW_PACKAGE_DAYS:
        return [Finding(
            "dependency.brand-new", "deps", Severity.MEDIUM,
            f"`{dep.name}` was first published {(now - first).days} days ago", dep.path, dep.line, snippet,
            "Squatted and malicious packages are usually new. Check who publishes it before trusting it.",
            "Read the package's source and maintainers, or pick an established alternative.",
            "CWE-1357", ["supply-chain"])]
    return []


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def _fix_for(dep: Dep, advisory: dict[str, Any]) -> str | None:
    """The smallest version above the one in use that the advisory says is fixed.

    An advisory lists a fix per release line (4.2.17, 5.0.10, 5.1.4) and, for some databases,
    the git commit of the fix as well; only versions of this package count.
    """
    fixed = {
        e["fixed"]
        for a in advisory.get("affected", [])
        if str(a.get("package", {}).get("name", dep.name)).lower().replace("_", "-") == dep.name.lower().replace("_", "-")
        for rg in a.get("ranges", []) if rg.get("type") != "GIT"
        for e in rg.get("events", []) if "fixed" in e
    }
    above = [v for v in fixed if _version_key(v) > _version_key(dep.version or "0")]
    return min(above, key=_version_key, default=None)


def _osv(client: httpx.Client, deps: list[Dep]) -> list[Finding]:
    """One finding per vulnerable package, the way a developer fixes it: a single upgrade.

    OSV often lists the same flaw twice (a GHSA and a PYSEC entry with the same CVE), so
    advisories are merged by their CVE before they're counted.
    """
    # A pin and the lockfile beside it name the same version: report it where it's declared.
    unique: dict[tuple[str, str, str | None, str], Dep] = {}
    for d in sorted(deps, key=lambda d: d.locked):
        unique.setdefault((d.ecosystem, d.name.lower(), d.version, d.path.rpartition("/")[0]), d)
    deps = list(unique.values())
    out = []
    details: dict[str, dict[str, Any]] = {}
    for start in range(0, len(deps), BATCH):
        batch = deps[start:start + BATCH]
        queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in batch]
        r = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
        r.raise_for_status()
        for dep, result in zip(batch, r.json()["results"], strict=True):
            for v in result.get("vulns", []):
                if v["id"] not in details:
                    detail = client.get(f"https://api.osv.dev/v1/vulns/{v['id']}")
                    detail.raise_for_status()
                    details[v["id"]] = detail.json()
            known = [details[v["id"]] for v in result.get("vulns", []) if not details[v["id"]].get("withdrawn")]
            if known:
                out.append(_vulnerable(dep, known))
    return out


def _vulnerable(dep: Dep, known: list[dict[str, Any]]) -> Finding:
    advisories: dict[str, dict[str, Any]] = {}
    for detail in known:
        cves = sorted(a for a in detail.get("aliases", []) if a.startswith("CVE"))
        seen = advisories.setdefault(cves[0] if cves else detail["id"], {
            "id": cves[0] if cves else detail["id"], "cve": cves[0] if cves else "", "summary": "",
            "severity": None, "fix": None})
        seen["summary"] = seen["summary"] or detail.get("summary") or ""
        sev = GHSA_SEVERITY.get(str(detail.get("database_specific", {}).get("severity", "")).upper())
        if sev and (seen["severity"] is None or sev > seen["severity"]):
            seen["severity"] = sev
        seen["fix"] = seen["fix"] or _fix_for(dep, detail)
    for a in advisories.values():
        a["severity"] = a["severity"] or Severity.HIGH  # not rated yet: treat it as high until someone looks
    items = sorted(advisories.values(), key=lambda a: -a["severity"])
    unfixed = [a["id"] for a in items if not a["fix"]]
    needed = max((a["fix"] for a in items if a["fix"]), key=_version_key, default=None)
    n = len(items)
    lines = [f"- {a['id']} ({a['severity'].label}): {a['summary'] or 'see the advisory'}" for a in items]
    if needed is None:
        fix = "No fixed version is listed yet; see the advisories."
    elif unfixed:
        fix = f"Upgrade to {dep.name} {needed} or later. No fix is listed yet for {', '.join(unfixed)}."
    else:
        fix = f"Upgrade to {dep.name} {needed} or later; that version fixes all of them."
    return Finding(
        "dependency.known-vulnerabilities", "deps", items[0]["severity"],
        f"{dep.name} {dep.version} has {n} known vulnerabilit{'y' if n == 1 else 'ies'}",
        dep.path, dep.line, f"{dep.name}=={dep.version}",
        f"{n} published advisor{'y' if n == 1 else 'ies'} affect {dep.name} {dep.version}:\n" + "\n".join(lines),
        fix, ", ".join(sorted({a["cve"] for a in items if a["cve"]})) or ", ".join(a["id"] for a in items),
        ["dependency"])
