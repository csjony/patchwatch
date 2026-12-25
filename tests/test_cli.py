import json

from patchwatch import cli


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
