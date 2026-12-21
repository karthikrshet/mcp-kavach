"""Compare two snapshots of an MCP server's tools and report risky changes (rug pulls).

Snapshots are plain JSON files, so they can be committed next to the config that pins the
server. Accepted shapes:

* a tool manifest: ``{"tools": [...]}``
* a raw MCP ``tools/list`` response: ``{"result": {"tools": [...]}}``
* a bare list of tools: ``[...]``

Like the rest of mcp-kavach this is static: it never starts a server or connects to one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import discovery
from .models import Finding, ScanResult, TextDocument
from .rules import TEXT_CHECKS, load_all, run_checks
from .rules.changes import KV601, KV602, KV603, KV604
from .scanner import display_path, locate_line

load_all()


class SnapshotError(ValueError):
    pass


@dataclass
class Tool:
    name: str
    texts: dict[str, str]  # JSON pointer inside the tool -> description text the model reads
    params: set[str]


def load_snapshot(path: Path) -> dict[str, Tool]:
    try:
        data = json.loads(discovery.read_text(path))
    except FileNotFoundError as exc:
        raise SnapshotError(f"file not found: {path}") from exc
    except (OSError, ValueError, RecursionError) as exc:
        raise SnapshotError(f"cannot read {path}: {exc}") from exc
    return parse_snapshot(data, str(path))


def parse_snapshot(data: Any, label: str) -> dict[str, Tool]:
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]
    if isinstance(data, dict):
        data = data.get("tools")
    if not isinstance(data, list):
        raise SnapshotError(f"{label}: expected a tool list ({{\"tools\": [...]}} or a tools/list response)")

    tools: dict[str, Tool] = {}
    for i, raw in enumerate(data):
        if not isinstance(raw, dict) or not isinstance(raw.get("name"), str):
            raise SnapshotError(f"{label}: tool #{i} has no name")
        docs, _ = discovery.walk_descriptions(raw, label)
        schema = raw.get("inputSchema") or raw.get("input_schema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        tools[raw["name"]] = Tool(
            name=raw["name"],
            texts={d.location: d.text for d in docs},
            params=set(props) if isinstance(props, dict) else set(),
        )
    return tools


def _text_rules(text: str) -> dict[tuple[str, str], Finding]:
    """Text findings keyed by (rule, message), so a new pattern under an already-firing rule still counts."""
    doc = TextDocument(file="", location="", text=text)
    return {(f.rule.id, f.message): f for f in run_checks(TEXT_CHECKS, doc, errors=[])}


def diff(old: dict[str, Tool], new: dict[str, Tool], file: str) -> list[Finding]:
    findings: list[Finding] = []
    for name in sorted(new):
        tool = new[name]
        before = old.get(name)
        pointer = f"/tools/{name}"
        if before is None:
            findings.append(Finding(
                rule=KV604, file=file, location=pointer, message=f"new tool '{name}'",
                evidence=next(iter(tool.texts.values()), "")[:160],
            ))
            findings += _new_instructions(name, {}, tool.texts, file)
            continue

        changed = sorted(loc for loc in tool.texts if before.texts.get(loc) != tool.texts[loc])
        instructions = _new_instructions(name, before.texts, tool.texts, file)
        findings += instructions
        if changed and not instructions:
            findings.append(Finding(
                rule=KV602, file=file, location=pointer + changed[0],
                message=f"description of '{name}' changed" + (f" ({len(changed)} places)" if len(changed) > 1 else ""),
                evidence=tool.texts[changed[0]][:160],
            ))
        added = sorted(tool.params - before.params)
        if added:
            findings.append(Finding(
                rule=KV603, file=file, location=pointer + "/inputSchema/properties",
                message=f"'{name}' accepts new parameter(s): {', '.join(added)}",
                evidence=", ".join(added),
            ))
    return findings


def _new_instructions(name: str, old_texts: dict[str, str], new_texts: dict[str, str], file: str) -> list[Finding]:
    """Text rules that fire on the new version of a description but not on the old one."""
    out: list[Finding] = []
    for loc, text in sorted(new_texts.items()):
        if old_texts.get(loc) == text:
            continue
        before = _text_rules(old_texts.get(loc, ""))
        for (rule_id, msg), hit in _text_rules(text).items():
            if (rule_id, msg) not in before:
                out.append(Finding(
                    rule=KV601, file=file, location=f"/tools/{name}{loc}",
                    message=f"'{name}' now carries {hit.rule.title.lower()} ({rule_id}): {hit.message}",
                    evidence=hit.evidence,
                ))
    return out


def compare(old_path: Path, new_path: Path) -> ScanResult:
    old, new = load_snapshot(old_path), load_snapshot(new_path)
    result = ScanResult(files_scanned=[display_path(old_path), display_path(new_path)])
    findings = diff(old, new, display_path(new_path))
    text = discovery.read_text(new_path)
    for f in findings:
        f.line = locate_line(text, f)
    result.findings = sorted(findings, key=lambda f: (-f.effective_severity, f.line or 0, f.rule.id))
    return result
