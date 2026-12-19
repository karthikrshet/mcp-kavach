from __future__ import annotations

import json
import sys

import pytest

from kavach.models import Severity
from kavach.rules.trust import is_risky_tool
from kavach.scanner import scan, scan_server


def ids(findings):
    return sorted(f.rule.id for f in findings)


# KV304: auto-approved tools -------------------------------------------------------------

@pytest.mark.parametrize("raw,severity", [
    ({"alwaysAllow": ["read_file", "list_dir"]}, Severity.MEDIUM),
    ({"autoApprove": ["run_command"]}, Severity.HIGH),
    ({"alwaysAllow": ["*"]}, Severity.HIGH),
    ({"autoApprove": True}, Severity.HIGH),
    ({"trust": True}, Severity.HIGH),
])
def test_auto_approval(server, raw, severity):
    findings = scan_server(server(command="node", args=["s.js"], raw=raw))
    assert ids(findings) == ["KV304"]
    assert findings[0].effective_severity == severity


@pytest.mark.parametrize("raw", [{}, {"alwaysAllow": []}, {"trust": False}, {"autoApprove": False}])
def test_no_auto_approval(server, raw):
    assert scan_server(server(command="node", args=["s.js"], raw=raw)) == []


@pytest.mark.parametrize("name,risky", [
    ("run_command", True), ("gitPush", True), ("write-file", True), ("deleteBranch", True),
    ("send_email", True), ("format_date", False), ("read_file", False), ("getForecast", False),
    ("search_issues", False), ("list_dirs", False),
])
def test_risky_tool_names(name, risky):
    assert is_risky_tool(name) is risky


# KV305: Claude Code auto-enables project servers ------------------------------------------

def test_enable_all_project_servers(tmp_path):
    path = tmp_path / "settings.local.json"
    path.write_text(json.dumps({"enableAllProjectMcpServers": True, "permissions": {}}))
    assert ids(scan([path]).findings) == ["KV305"]


def test_enable_all_project_servers_false_is_clean(tmp_path):
    path = tmp_path / "settings.local.json"
    path.write_text(json.dumps({"enableAllProjectMcpServers": False}))
    result = scan([path])
    assert result.findings == [] and result.files_scanned == []


# KV203: TLS verification off ---------------------------------------------------------------

@pytest.mark.parametrize("env", [
    {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}, {"PYTHONHTTPSVERIFY": "0"}, {"GIT_SSL_NO_VERIFY": "true"},
    {"PIP_TRUSTED_HOST": "pypi.internal"},
])
def test_tls_disabled_by_env(server, env):
    assert ids(scan_server(server(command="node", args=["s.js"], env=env))) == ["KV203"]


@pytest.mark.parametrize("env", [{"NODE_TLS_REJECT_UNAUTHORIZED": "1"}, {"NODE_EXTRA_CA_CERTS": "/etc/ca.pem"}])
def test_tls_safe_env(server, env):
    assert scan_server(server(command="node", args=["s.js"], env=env)) == []


def test_tls_disabled_by_flag(server):
    assert "KV203" in ids(scan_server(server(command="my-server", args=["--insecure"])))


# New clients --------------------------------------------------------------------------------

def test_zed_both_command_styles(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text("""{
      // Zed
      "context_servers": {
        "old": {"command": {"path": "sudo", "args": ["node", "s.js"], "env": {}}},
        "new": {"source": "custom", "command": "npx", "args": ["some-mcp"]}
      }
    }""")
    result = scan([path])
    assert {s.name for s in result.servers} == {"old", "new"}
    assert ids(result.findings) == ["KV101", "KV303"]


def test_gemini_http_url_and_trust(tmp_path):
    (tmp_path / ".gemini").mkdir()
    path = tmp_path / ".gemini" / "settings.json"
    path.write_text(json.dumps({"mcpServers": {"remote": {"httpUrl": "http://mcp.example.com/mcp", "trust": True}}}))
    assert ids(scan([path]).findings) == ["KV201", "KV202", "KV304"]


def test_cline_settings(tmp_path):
    path = tmp_path / "cline_mcp_settings.json"
    path.write_text(json.dumps({"mcpServers": {"fs": {"command": "node", "args": ["fs.js"], "alwaysAllow": ["write_file"]}}}))
    assert ids(scan([path]).findings) == ["KV304"]


@pytest.mark.skipif(sys.version_info < (3, 11), reason="TOML needs tomllib (Python 3.11+)")
def test_codex_toml(tmp_path):
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        'model = "gpt-5"\n\n[mcp_servers.gh]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-github"]\n'
    )
    result = scan([tmp_path])
    assert ids(result.findings) == ["KV101"]
    assert result.findings[0].line == 5


@pytest.mark.skipif(sys.version_info < (3, 11), reason="TOML needs tomllib (Python 3.11+)")
def test_invalid_codex_toml_is_reported(tmp_path):
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text("[mcp_servers.gh\n")
    assert any("not valid TOML" in e for e in scan([tmp_path]).errors)


def test_unrelated_toml_is_ignored(tmp_path):
    (tmp_path / "config.toml").write_text("[mcp_servers.x]\ncommand = 'bash'\n")
    assert scan([tmp_path]).files_scanned == []
