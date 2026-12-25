"""SARIF 2.1.0 output, which GitHub code scanning shows on pull requests."""

from __future__ import annotations

from typing import Any

from . import __version__
from .models import Finding, Severity

LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "name": f.rule_id.replace(".", "_"),
            "shortDescription": {"text": f.title},
            "help": {"text": f.fix or f.message},
            "properties": {"tags": ["security", *f.tags, *([f.cwe] if f.cwe else [])],
                           "security-severity": SCORE[f.severity]},
        })
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": max(1, f.line)},
            }}],
            "partialFingerprints": {"patchwatch/v1": f.fingerprint},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Patchwatch", "version": __version__,
                                "informationUri": "https://github.com/csjony/patchwatch",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
