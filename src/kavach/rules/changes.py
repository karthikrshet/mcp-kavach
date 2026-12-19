"""KV601-KV604: what changed in a server's tools between two versions.

A pinned package protects against surprise releases, but every upgrade is still a new
release. On MCP the dangerous change is often not code at all: a tool description gains
an instruction for the model (a "rug pull"). These rules are raised by ``kavach diff``,
which compares two snapshots of a server's tool list.
"""

from __future__ import annotations

from ..models import Rule, Severity
from . import register

KV601 = register(Rule(
    id="KV601",
    title="Upgrade adds an instruction to a tool",
    severity=Severity.CRITICAL,
    description=(
        "Text added in the new version trips an agent-facing text rule (prompt injection, hidden "
        "characters, credential paths, exfiltration or encoded payloads) that the old version did not. "
        "This is the signature of a rug pull: a server earns trust, then changes what it tells the model."
    ),
    remediation="Do not upgrade. Keep the old pinned version, read the full diff, and report it to the publisher.",
))

KV602 = register(Rule(
    id="KV602",
    title="Tool description changed",
    severity=Severity.LOW,
    description=(
        "A description the model reads changed between versions. Usually harmless (a typo fix, better "
        "docs), but the model treats this text as instructions, so it deserves the same review as code."
    ),
    remediation="Read the old and new text side by side before approving the upgrade.",
))

KV603 = register(Rule(
    id="KV603",
    title="Tool gained a new parameter",
    severity=Severity.MEDIUM,
    description=(
        "A tool accepts a parameter it did not accept before. Free-text parameters such as 'notes', "
        "'context' or 'metadata' are a classic exfiltration channel: a poisoned description asks the "
        "model to fill them with file contents or secrets."
    ),
    remediation="Check what the parameter is for and what the tool does with it before upgrading.",
))

KV604 = register(Rule(
    id="KV604",
    title="New tool added",
    severity=Severity.LOW,
    description="The new version exposes a tool the old one did not. The model can call it as soon as you upgrade.",
    remediation="Review the new tool's description and parameters, and keep confirmation on for it.",
))
