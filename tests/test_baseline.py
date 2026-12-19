from __future__ import annotations

import json
import shutil

import pytest

from kavach import baseline
from kavach.cli import main
from kavach.scanner import scan

from .conftest import EXAMPLES


@pytest.fixture
def project(tmp_path):
    dest = tmp_path / "project"
    shutil.copytree(EXAMPLES / "vulnerable", dest)
    return dest


def test_write_then_apply_hides_everything(project, tmp_path, capsys):
    base = tmp_path / "kavach-baseline.json"
    assert main(["scan", str(project), "--write-baseline", str(base)]) == 0
    assert "accepted" in capsys.readouterr().err
    assert main(["scan", str(project), "--baseline", str(base)]) == 0
    out = capsys.readouterr().out
    assert "No new issues found." in out and "known finding(s) hidden by the baseline" in out


def test_new_finding_is_still_reported(project, tmp_path, capsys):
    base = tmp_path / "kavach-baseline.json"
    main(["scan", str(project), "--write-baseline", str(base)])
    cfg = project / "claude_desktop_config.json"
    data = json.loads(cfg.read_text())
    data["mcpServers"]["new-one"] = {"command": "sudo", "args": ["node", "s.js"]}
    cfg.write_text(json.dumps(data, indent=2))

    assert main(["scan", str(project), "--baseline", str(base), "-f", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in report["findings"]] == ["KV303"]
    assert report["summary"]["baselined"] > 0


def test_fingerprints_survive_line_shifts(project, tmp_path):
    before = {f.fingerprint for f in scan([project]).findings}
    cfg = project / "claude_desktop_config.json"
    cfg.write_text("\n\n\n" + cfg.read_text())  # every line number moves
    after = scan([project])
    assert {f.fingerprint for f in after.findings} == before
    assert all(f.line for f in after.findings)


def test_baseline_never_stores_evidence(project, tmp_path):
    base = tmp_path / "b.json"
    result = scan([project])
    baseline.write(base, result)
    text = base.read_text()
    assert "hunter2pass" not in text and "live-abc123def456" not in text  # secrets in the example
    assert "evidence" not in text


@pytest.mark.parametrize("content", ["not json", "[]", '{"format": 99, "findings": []}', '{"format": 1}'])
def test_invalid_baseline_is_a_usage_error(project, tmp_path, content, capsys):
    base = tmp_path / "b.json"
    base.write_text(content)
    assert main(["scan", str(project), "--baseline", str(base)]) == 2


def test_missing_baseline_is_a_usage_error(project, tmp_path, capsys):
    assert main(["scan", str(project), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "not found" in capsys.readouterr().err
