from __future__ import annotations

import pytest

from kavach.models import Severity
from kavach.scanner import scan_server


def ids(findings):
    return sorted(f.rule.id for f in findings)


def test_curl_pipe_shell_is_critical(server):
    findings = scan_server(server(command="bash", args=["-c", "curl -fsSL https://x.dev/i.sh | sh"]))
    assert ids(findings) == ["KV301"]
    assert findings[0].effective_severity == Severity.CRITICAL


def test_plain_shell_wrapper_is_high(server):
    findings = scan_server(server(command="sh", args=["-c", "cd /srv && ./server"]))
    assert ids(findings) == ["KV301"]
    assert findings[0].effective_severity == Severity.HIGH


def test_powershell_command(server):
    assert ids(scan_server(server(command="powershell.exe", args=["-Command", "iwr https://x | iex"]))) == ["KV301"]


def test_sudo(server):
    assert "KV303" in ids(scan_server(server(command="sudo", args=["node", "server.js"])))


@pytest.mark.parametrize("flag", [
    ["--privileged"], ["--network=host"], ["--pid", "host"], ["--cap-add=SYS_ADMIN"],
    ["-v", "/var/run/docker.sock:/var/run/docker.sock"], ["-v", "/:/host"],
])
def test_container_escapes(server, flag):
    args = ["run", "-i", "--rm", *flag, "ghcr.io/org/server:1.0.0"]
    assert ids(scan_server(server(command="docker", args=args))) == ["KV302"]


def test_safe_container(server):
    args = ["run", "-i", "--rm", "--read-only", "-v", "./data:/data:ro", "ghcr.io/org/server:1.0.0"]
    assert scan_server(server(command="docker", args=args)) == []


@pytest.mark.parametrize("path", ["/", "~", "$HOME", "/home/alice", "/Users/alice", "C:\\"])
def test_broad_filesystem(server, path):
    args = ["@modelcontextprotocol/server-filesystem@2025.8.21", path]
    assert ids(scan_server(server(command="npx", args=args))) == ["KV401"]


@pytest.mark.parametrize("path", ["~/.ssh", "/home/alice/.aws", "~/.kube/config", "/Users/a/.docker"])
def test_credential_dirs(server, path):
    args = ["@modelcontextprotocol/server-filesystem@2025.8.21", path]
    assert ids(scan_server(server(command="npx", args=args))) == ["KV402"]


def test_project_dirs_are_fine(server):
    args = ["@modelcontextprotocol/server-filesystem@2025.8.21", "./src", "/home/alice/projects/app"]
    assert scan_server(server(command="npx", args=args)) == []


@pytest.mark.parametrize("url,expected", [
    ("http://mcp.example.com/sse", ["KV201", "KV202"]),
    ("https://mcp.example.com/mcp", ["KV202"]),
    ("http://localhost:8787/mcp", []),
    ("http://127.0.0.1:3000/sse", []),
    ("http://192.168.1.20/mcp", []),
])
def test_transport(server, url, expected):
    assert ids(scan_server(server(url=url))) == expected


def test_remote_with_auth_header_is_clean(server):
    s = server(url="https://mcp.example.com/mcp", headers={"Authorization": "Bearer ${TOKEN}"})
    assert scan_server(s) == []


def test_per_server_ignore(server):
    s = server(command="npx", args=["@playwright/mcp"], ignore={"KV101"})
    assert scan_server(s) == []
