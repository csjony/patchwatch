"""Builds the demo site's data: three scans of the sample app, with a reviewer in between.

    python demo/build.py OUT_DIR

1. Scan examples/notes-app as the assistant wrote it.
2. Apply stages/2-fixes.patch (a developer's fixes) and scan again. A reviewer marks one
   finding as a false positive and accepts one risk until a date.
3. Apply stages/3-search.patch (the assistant adds search) and scan a third time.

Everything goes through the real scanners and the real store; the dates are fixed so the
page reads the same on every build.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from patchwatch import __version__
from patchwatch.models import SLA_DAYS
from patchwatch.sarif import to_sarif
from patchwatch.scan import run
from patchwatch.store import ACCEPTED, FALSE_POSITIVE, Store

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
DAY = dt.timedelta(days=1)
# The first scan is 15 days before the build, so "today" on the page is the day the page was built and the
# deadlines read the same on every build (CI rebuilds the page daily).
_BUILT = dt.datetime.now(dt.UTC).replace(hour=10, minute=0, second=0, microsecond=0)
T1 = _BUILT - 15 * dt.timedelta(days=1)
STAGES = [
    ("a1f3c92", "The assistant's first version", None, T1),
    ("b7d40e1", "A developer fixes the findings", "2-fixes.patch", T1 + 6 * DAY),
    ("c2e95ab", "The assistant adds search", "3-search.patch", T1 + 13 * DAY),
]
NOW = T1 + 15 * DAY  # "today" on the page: two days after the third scan


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    store = Store("sqlite://")
    work = Path(tempfile.mkdtemp()) / "notes-app"
    shutil.copytree(EXAMPLES / "notes-app", work)
    scans = []
    for commit, label, patch, at in STAGES:
        if patch:
            subprocess.run(["patch", "-s", "-p1", "-d", str(work), "-i", str(EXAMPLES / "stages" / patch)], check=True)  # noqa: S603,S607
        result = run(work)
        if result.skipped:
            # The page is only honest if every scanner ran; fail the build otherwise.
            sys.exit(f"scanners skipped: {result.skipped}")
        ingest = store.ingest("notes-app", commit, result.findings, at=at, label=label)
        scans.append({"commit": commit, "label": label, "at": at.isoformat(), **ingest.counts(),
                      "total": len(result.findings),
                      "new_rules": sorted({f.rule_id for f in ingest.new})})
        if commit == "b7d40e1":
            triage(store, at)
        last = result
    issues = [with_context(i.as_dict(NOW), work) for i in store.issues("notes-app")]
    data = {
        "version": __version__, "project": "notes-app", "now": NOW.isoformat(),
        "sla_days": {s.label: d for s, d in SLA_DAYS.items()},
        "scans": scans, "issues": issues,
        "latest": {"sarif_results": len(to_sarif(last.findings)["runs"][0]["results"])},
        "built": dt.datetime.now(dt.UTC).isoformat(timespec="minutes"),
    }
    (out / "data.json").write_text(json.dumps(data, indent=1))
    for name in ("index.html", "app.js", "demo.css"):  # the dashboard the server itself serves
        shutil.copy(ROOT / "src" / "patchwatch" / "web" / name, out / name)
    shutil.copytree(ROOT / "src" / "patchwatch" / "web" / "fonts", out / "fonts", dirs_exist_ok=True)
    (out / "patchwatch.sarif").write_text(json.dumps(to_sarif(last.findings), indent=1))
    counts = {k: sum(i["status"] == k for i in issues) for k in ("open", "fixed", "accepted", "false_positive")}
    print(f"wrote {out}: {len(issues)} findings tracked {counts}; scans {[(s['new'], s['fixed'], s['reopened']) for s in scans]}")


def with_context(issue: dict, work: Path, around: int = 3) -> dict:
    """Adds the lines around a finding that is still in the code, so the page can show it in place."""
    src = work / issue["path"]
    if issue["status"] == "fixed" or not src.is_file():
        return issue
    lines = src.read_text(errors="replace").splitlines()
    n = issue["line"]
    if not 1 <= n <= len(lines):
        return issue
    start = max(1, n - around)
    issue["context"] = {"start": start, "lines": lines[start - 1 : min(len(lines), n + around)]}
    return issue


def triage(store: Store, at: dt.datetime) -> None:
    """What a reviewer does after the second scan."""
    for issue in store.issues("notes-app", "open"):
        if issue.rule_id == "js.sql-built-from-strings":
            store.triage(issue.id, FALSE_POSITIVE, "maya@notes.example",
                         "The ORDER BY value comes from the fixed SORTS map, never from the request.", at=at + DAY)
        elif issue.rule_id == "js.cors-any-origin-with-credentials":
            store.triage(issue.id, ACCEPTED, "maya@notes.example",
                         "Only our own front end calls this API today; an allow-list ships with the custom domain.",
                         until=at + 40 * DAY, at=at + DAY)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
