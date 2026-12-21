"""Core data types used across mcp-kavach."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity '{value}' (expected one of: {valid})") from exc

    def label(self) -> str:
        return self.name.lower()


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    help_uri: str | None = None
    source: str = "mcp-kavach"  # set to the plugin's name for rules that come from a rule pack


@dataclass
class Finding:
    rule: Rule
    file: str
    location: str
    message: str
    evidence: str = ""
    severity: Severity | None = None
    line: int | None = None

    @property
    def effective_severity(self) -> Severity:
        return self.severity if self.severity is not None else self.rule.severity

    @property
    def fingerprint(self) -> str:
        """Stable identity for baselines and SARIF. Excludes line numbers, so edits elsewhere in a
        file do not make an old finding look new; excludes evidence, which may hold redacted secrets."""
        key = "\x1f".join((self.rule.id, self.file, self.location, self.message))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule.id,
            "title": self.rule.title,
            "severity": self.effective_severity.label(),
            "file": self.file,
            "location": self.location,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.rule.remediation,
        }


@dataclass
class Server:
    """A normalised MCP server entry, regardless of which client config it came from."""

    name: str
    file: str
    pointer: str
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    transport: str | None = None
    ignore: set[str] = field(default_factory=set)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def argv(self) -> list[str]:
        return ([self.command] if self.command else []) + list(self.args)


@dataclass
class TextDocument:
    """Free text that an agent will read: skill files, tool descriptions, prompts."""

    file: str
    location: str
    text: str
    line_offset: int = 0


@dataclass
class ScanResult:
    files_scanned: list[str] = field(default_factory=list)
    servers: list[Server] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    incomplete: int = 0  # live servers that were requested but could not be inspected
    baselined: int = 0  # findings hidden because they are recorded in a baseline file

    def counts(self) -> dict[str, int]:
        out = {s.label(): 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.effective_severity.label()] += 1
        return out

    def summary_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": len(self.files_scanned),
            "servers": len(self.servers),
            "findings": len(self.findings),
            "baselined": self.baselined,
            "by_severity": self.counts(),
        }


def as_plain(obj: Any) -> Any:
    return asdict(obj)
