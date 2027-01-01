"""patchwatch scan | upload | serve"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .models import Finding, Severity
from .sarif import to_sarif
from .scan import SCANNERS, run

COLOR = {Severity.CRITICAL: "\033[35m", Severity.HIGH: "\033[31m", Severity.MEDIUM: "\033[33m", Severity.LOW: "\033[36m"}


def table(findings: list[Finding], color: bool) -> str:
    if not findings:
        return "No findings."
    rows = []
    for f in findings:
        sev = f.severity.label.upper().ljust(8)
        if color:
            sev = f"{COLOR[f.severity]}{sev}\033[0m"
        rows.append(f"{sev} {f.path}:{f.line}  {f.title}\n         {f.rule_id} · {f.cwe}  {f.fix}")
    counts = {s.label: sum(f.severity == s for f in findings) for s in reversed(Severity)}
    return "\n".join(rows) + "\n\n" + ", ".join(f"{n} {k}" for k, n in counts.items() if n)


def gate(findings: list[Finding], baseline: Path | None, fail_on: str) -> list[Finding]:
    """Findings that should fail the build: at or above the threshold and not in the baseline.

    With a baseline from the target branch, a pull request fails only on what it introduced,
    so old debt doesn't block every change.
    """
    known: set[str] = set()
    if baseline and baseline.exists():
        known = {f["fingerprint"] for f in json.loads(baseline.read_text())["findings"]}
    threshold = Severity.parse(fail_on)
    return [f for f in findings if f.severity >= threshold and f.fingerprint not in known]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="patchwatch", description="Security review for AI-written code.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a directory")
    s.add_argument("path", type=Path)
    s.add_argument("--only", action="append", choices=sorted(SCANNERS))
    s.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    s.add_argument("--out", type=Path)
    s.add_argument("--baseline", type=Path, help="JSON output from the target branch")
    s.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical", "never"])
    s.add_argument("--allow-skipped", action="store_true",
                   help="pass even if a scanner couldn't finish (by default that exits with 3)")
    u = sub.add_parser("upload", help="send a JSON scan to a Patchwatch server")
    u.add_argument("file", type=Path)
    u.add_argument("--server", required=True)
    u.add_argument("--project", required=True)
    u.add_argument("--commit", required=True)
    u.add_argument("--label", default="")
    u.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical", "never"])
    v = sub.add_parser("serve", help="run the dashboard and API")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    a = ap.parse_args(argv)

    if a.cmd == "scan":
        result = run(a.path, a.only)
        for name, why in result.skipped.items():
            print(f"warning: the {name} scanner didn't finish: {why}", file=sys.stderr)
        if a.format == "table":
            text = table(result.findings, color=a.out is None and sys.stdout.isatty())
        elif a.format == "json":
            text = json.dumps({"findings": [f.to_dict() for f in result.findings], "completed": result.completed,
                               "skipped": result.skipped}, indent=2)
        else:
            text = json.dumps(to_sarif(result.findings), indent=2)
        if a.out:
            a.out.write_text(text + "\n")
        else:
            print(text)
        if a.fail_on == "never":
            return 0
        blocking = gate(result.findings, a.baseline, a.fail_on)
        if blocking:
            print(f"\n{len(blocking)} new finding(s) at {a.fail_on} or above.", file=sys.stderr)
            return 1
        if result.skipped and not a.allow_skipped:
            # A gate that passes because a scanner crashed is worse than no gate.
            print(f"\nNot passing: {', '.join(result.skipped)} didn't finish. Use --allow-skipped to pass anyway.",
                  file=sys.stderr)
            return 3
        return 0

    if a.cmd == "upload":
        import httpx

        token = os.environ.get("PATCHWATCH_TOKEN")
        if not token:
            print("PATCHWATCH_TOKEN is not set", file=sys.stderr)
            return 2
        scan = json.loads(a.file.read_text())
        findings = [{k: v for k, v in f.items() if k != "fingerprint"} for f in scan["findings"]]
        body = {"commit": a.commit, "label": a.label, "findings": findings, "completed": scan.get("completed"),
                "fail_on": a.fail_on}
        r = httpx.post(f"{a.server.rstrip('/')}/api/projects/{a.project}/scans", json=body,
                       headers={"authorization": f"Bearer {token}"}, timeout=60)
        if r.is_error:
            print(f"The server answered {r.status_code}: {r.text[:500]}", file=sys.stderr)
            return 2
        res = r.json()
        print(f"{res['new']} new, {res['reopened']} reopened, {res['fixed']} fixed, {res['still_open']} still open")
        return 0 if res["passed"] else 1

    import uvicorn

    from .api import create_app

    uvicorn.run(create_app(), host=a.host, port=a.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
