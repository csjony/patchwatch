import json

import httpx

from patchwatch import cli, scan


def test_scan_json_and_baseline_gate(write, tmp_path, capsys):
    root = write("app.py", "import subprocess\nsubprocess.run(f'ls {x}', shell=True)\n")
    out = tmp_path / "scan.json"
    assert cli.main(["scan", str(root), "--only", "semgrep", "--only", "ai", "--format", "json",
                     "--out", str(out)]) == 1
    data = json.loads(out.read_text())
    assert [f["rule_id"] for f in data["findings"]] == ["py.shell-command-from-input"]
    # The same finding in the baseline (the target branch) doesn't fail a pull request.
    assert cli.main(["scan", str(root), "--only", "semgrep", "--baseline", str(out)]) == 0


def test_sarif_output(write, capsys):
    root = write("app.py", "import yaml\nyaml.load(open('x'))\n")
    assert cli.main(["scan", str(root), "--only", "semgrep", "--format", "sarif", "--fail-on", "never"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Patchwatch"
    assert run["results"][0]["ruleId"] == "py.unsafe-deserialization"
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"


def test_the_gate_does_not_pass_when_a_scanner_crashes(write, monkeypatch, capsys):
    def broken(root):
        raise RuntimeError("out of memory")

    root = write("app.py", "x = 1\n")
    monkeypatch.setitem(scan.SCANNERS, "semgrep", broken)
    args = ["scan", str(root), "--only", "semgrep", "--only", "secrets"]
    assert cli.main(args) == 3
    assert "semgrep didn't finish" in capsys.readouterr().err
    assert cli.main([*args, "--allow-skipped"]) == 0
    assert cli.main([*args, "--format", "json", "--fail-on", "never"]) == 0
    data = json.loads(capsys.readouterr().out.split("No findings.")[-1])
    assert data["completed"] == ["secrets"] and "out of memory" in data["skipped"]["semgrep"]


def test_upload_says_which_scanners_finished(tmp_path, monkeypatch, capsys):
    sent = {}

    def post(url, json, headers, timeout):
        sent.update(json)
        return httpx.Response(200, json={"new": 0, "reopened": 0, "fixed": 0, "still_open": 0, "passed": True})

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setenv("PATCHWATCH_TOKEN", "t")
    out = tmp_path / "scan.json"
    out.write_text(json.dumps({"findings": [], "completed": ["ai"], "skipped": {"deps": "offline"}}))
    args = ["upload", str(out), "--server", "https://pw.example", "--project", "p", "--commit", "abcd"]
    assert cli.main(args) == 0 and sent["completed"] == ["ai"]
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(401, json={"detail": "Invalid upload token"}))
    assert cli.main(args) == 2 and "Invalid upload token" in capsys.readouterr().err
