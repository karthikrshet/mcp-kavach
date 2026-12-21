"""Output formats: human text, JSON, SARIF 2.1.0 (GitHub code scanning) and Markdown."""

from __future__ import annotations

import json
import os
import sys
from typing import TextIO

from . import __version__
from .models import ScanResult, Severity
from .rules import RULES

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
DIM, BOLD, GREEN, RESET = "\033[2m", "\033[1m", "\033[1;32m", "\033[0m"


def use_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def render_text(result: ScanResult, color: bool) -> str:
    def c(code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if color else s

    out: list[str] = []
    out.append(c(BOLD, f"mcp-kavach {__version__}") + c(DIM, "  security scan for AI agent configs"))
    servers = f", {len(result.servers)} MCP server(s)" if result.servers else ""
    out.append(c(DIM, f"scanned {len(result.files_scanned)} file(s){servers}"))
    out.append("")

    current = None
    for f in result.findings:
        if f.file != current:
            current = f.file
            out.append(c(BOLD, current))
        sev = f.effective_severity
        tag = c(COLORS[sev], f" {sev.name:<8} ")
        where = f":{f.line}" if f.line else ""
        out.append(f"  {tag} {c(BOLD, f.rule.id)} {f.message} {c(DIM, where)}")
        if f.evidence:
            out.append(c(DIM, f"             {f.evidence}"))
        out.append(c(DIM, f"             fix: {f.rule.remediation}"))
    if result.findings:
        out.append("")

    for err in result.errors:
        out.append(c(DIM, f"skipped: {err}"))

    counts = result.counts()
    if not result.findings:
        out.append(c(GREEN, "No new issues found." if result.baselined else "No issues found."
                     if not result.incomplete else "No issues found in what could be inspected."))
    else:
        parts = [c(COLORS[Severity[k.upper()]], f" {n} {k} ") for k, n in counts.items() if n]
        out.append(f"{len(result.findings)} finding(s): " + " ".join(parts))
    if result.baselined:
        out.append(c(DIM, f"{result.baselined} known finding(s) hidden by the baseline."))
    if not result.files_scanned:
        out.append(c(DIM, "No agent configs found. Pass a path, or run without --no-defaults to check known locations."))
    return "\n".join(out) + "\n"


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": {"name": "mcp-kavach", "version": __version__},
        "summary": result.summary_dict(),
        "files": result.files_scanned,
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }
    return json.dumps(payload, indent=2) + "\n"


SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error",
    Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def render_sarif(result: ScanResult) -> str:
    rules = [
        {
            "id": r.id,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation, "markdown": f"**Fix:** {r.remediation}"},
            "helpUri": r.help_uri or (
                f"https://github.com/karthikrshet/mcp-kavach/blob/main/docs/rules.md#{r.id.lower()}"
                if r.source == "mcp-kavach" else None
            ),
            "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
            "properties": {
                "security-severity": SECURITY_SEVERITY[r.severity],
                "tags": ["security", "mcp", "ai-agents"],
                "source": r.source,
            },
        }
        for r in sorted(RULES.values(), key=lambda r: r.id)
    ]
    for rule in rules:
        if rule["helpUri"] is None:
            del rule["helpUri"]
    results = []
    for f in result.findings:
        region = {"startLine": f.line} if f.line else {"startLine": 1}
        results.append({
            "ruleId": f.rule.id,
            "level": SARIF_LEVEL[f.effective_severity],
            "message": {"text": f"{f.message}. {f.evidence}".strip(". ") if f.evidence else f.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                    "region": region,
                },
                "logicalLocations": [{"fullyQualifiedName": f.location or "/"}],
            }],
            "partialFingerprints": {"kavach/v1": f.fingerprint},
            "properties": {"security-severity": SECURITY_SEVERITY[f.effective_severity]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mcp-kavach",
                "version": __version__,
                "informationUri": "https://github.com/karthikrshet/mcp-kavach",
                "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_markdown(result: ScanResult) -> str:
    counts = result.counts()
    lines = [
        "## mcp-kavach report",
        "",
        f"Scanned **{len(result.files_scanned)}** file(s) and **{len(result.servers)}** MCP server(s).",
        "",
        "| Severity | Count |", "| --- | --- |",
        *[f"| {k} | {n} |" for k, n in counts.items()],
        "",
    ]
    if result.findings:
        lines += ["| Severity | Rule | File | Finding |", "| --- | --- | --- | --- |"]
        for f in result.findings:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            msg = f.message.replace("|", "\\|")
            lines.append(f"| {f.effective_severity.label()} | `{f.rule.id}` | `{loc}` | {msg} |")
    else:
        lines.append("No issues found in what could be inspected." if result.incomplete else "No issues found.")
    return "\n".join(lines) + "\n"


def render(result: ScanResult, fmt: str, stream: TextIO = sys.stdout) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    if fmt == "markdown":
        return render_markdown(result)
    return render_text(result, use_color(stream))
