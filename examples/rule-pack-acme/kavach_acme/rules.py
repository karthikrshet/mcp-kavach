"""ACME001: company policy allows MCP servers only from approved npm scopes.

A typical in-house rule: kavach's built-in rules catch what is risky everywhere, a rule pack
adds what your organisation decided. Edit APPROVED_SCOPES, or set KAVACH_ACME_SCOPES to a
comma-separated list such as "@modelcontextprotocol,@acme".
"""

from __future__ import annotations

import os
from collections.abc import Iterator

from kavach.plugin import Finding, Rule, Server, Severity, register, server_check

APPROVED_SCOPES = {"@modelcontextprotocol", "@acme"}
RUNNERS = {"npx", "bunx"}

ACME001 = register(Rule(
    id="ACME001",
    title="MCP server from an unapproved npm scope",
    severity=Severity.HIGH,
    description=(
        "Acme allows MCP servers only from npm scopes that security has reviewed. Packages outside "
        "them have not been reviewed and may change owner at any time."
    ),
    remediation="Use an approved server, or ask security@acme.example to review this package and its scope.",
    help_uri="https://wiki.acme.example/security/mcp-servers",
))


def _approved() -> set[str]:
    configured = os.environ.get("KAVACH_ACME_SCOPES", "")
    return {s.strip() for s in configured.split(",") if s.strip()} or APPROVED_SCOPES


@server_check
def check_scope(server: Server) -> Iterator[Finding]:
    argv = server.argv
    if not argv or os.path.basename(argv[0]).lower().removesuffix(".cmd") not in RUNNERS:
        return
    package = next((a for a in argv[1:] if not a.startswith("-")), None)
    if not package:
        return
    scope = package.split("/")[0] if package.startswith("@") else "(unscoped)"
    if scope not in _approved():
        yield Finding(
            rule=ACME001,
            file=server.file,
            location=f"{server.pointer}/args",
            message=f"server '{server.name}' uses {package}, which is outside the approved scopes",
            evidence=package,
        )
