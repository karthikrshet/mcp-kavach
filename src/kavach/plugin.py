"""The stable API for writing mcp-kavach rule packs.

    from kavach.plugin import Finding, Rule, Severity, redact, register, server_check

    ACME001 = register(Rule(
        id="ACME001",
        title="Server from an unapproved npm scope",
        severity=Severity.HIGH,
        description="Company policy allows MCP servers only from approved npm scopes.",
        remediation="Use a server from an approved scope, or ask security to review this one.",
    ))

    @server_check
    def check_scope(server):
        ...
        yield Finding(rule=ACME001, file=server.file, location=server.pointer, message="...")

Rule ids are 2 to 10 capitals or digits followed by three digits (ACME001). The KV prefix is
reserved for built-in rules. Checks must be pure: no network, no subprocesses, no file writes,
and secrets passed through redact() before they reach evidence. See docs/plugins.md.
"""

from __future__ import annotations

from .models import Finding, Rule, Server, Severity, TextDocument
from .rules import config_check, redact, register, server_check, text_check

__all__ = [
    "Finding", "Rule", "Server", "Severity", "TextDocument",
    "config_check", "redact", "register", "server_check", "text_check",
]
