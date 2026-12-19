"""KV304-KV305: what the agent may do without asking you first."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ..models import Finding, Rule, Server, Severity
from . import config_check, register, server_check

KV304 = register(Rule(
    id="KV304",
    title="Tools run without confirmation",
    severity=Severity.MEDIUM,
    description=(
        "The config pre-approves tools (Cline 'alwaysAllow' or 'autoApprove', Gemini CLI 'trust'), so "
        "the agent calls them without asking. A single prompt injection in a web page, issue or file "
        "the agent reads can then trigger those tools with no human in the loop."
    ),
    remediation=(
        "Keep confirmation on for tools that write, delete, send or execute. "
        "Auto-approve only read-only tools from servers you trust."
    ),
))

KV305 = register(Rule(
    id="KV305",
    title="Project MCP servers enabled automatically",
    severity=Severity.MEDIUM,
    description=(
        "Claude Code's 'enableAllProjectMcpServers' starts every server in a repository's .mcp.json "
        "without asking. Cloning and opening an untrusted repository then runs whatever commands it lists."
    ),
    remediation="Remove the setting, or list the servers you approve in 'enabledMcpjsonServers' instead.",
))

RISKY_WORDS = {
    "exec", "execute", "shell", "command", "run", "terminal", "bash", "eval", "write", "edit", "create",
    "update", "delete", "remove", "rm", "move", "rename", "push", "merge", "deploy", "send", "email", "post",
    "publish", "transfer", "pay", "payment", "charge", "refund", "drop", "truncate", "kill", "install",
}
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def is_risky_tool(name: str) -> bool:
    """Match whole words, so run_command and gitPush count but format_date does not."""
    return any(w.lower() in RISKY_WORDS for w in _WORD.findall(name))


def _tool_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if value is True:
        return ["*"]
    return []


@server_check
def check_auto_approval(server: Server) -> Iterator[Finding]:
    raw = server.raw
    approved: list[str] = []
    for key in ("alwaysAllow", "autoApprove"):
        approved += _tool_list(raw.get(key))
    trusted = raw.get("trust") is True  # Gemini CLI: bypasses every confirmation for this server
    if not approved and not trusted:
        return

    risky = sorted({t for t in approved if t == "*" or is_risky_tool(t)})
    if trusted or "*" in approved:
        message = f"every tool on server '{server.name}' runs without confirmation"
        severity = Severity.HIGH
    elif risky:
        message = f"server '{server.name}' auto-approves tools that change things: {', '.join(risky)}"
        severity = Severity.HIGH
    else:
        message = f"server '{server.name}' auto-approves {len(approved)} tool(s)"
        severity = Severity.MEDIUM
    yield Finding(
        rule=KV304, file=server.file, location=server.pointer, severity=severity,
        message=message, evidence=", ".join(approved)[:160] if approved else "trust: true",
    )


@config_check
def check_project_servers(data: Any, file: str) -> Iterator[Finding]:
    if isinstance(data, dict) and data.get("enableAllProjectMcpServers") is True:
        yield Finding(
            rule=KV305, file=file, location="/enableAllProjectMcpServers",
            message="every MCP server in an opened repository's .mcp.json starts without approval",
            evidence='"enableAllProjectMcpServers": true',
        )
