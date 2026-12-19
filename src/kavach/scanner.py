"""Orchestrates discovery, parsing and rule execution.

The scanner is read-only by design: it opens files, it never runs the commands it
finds, never connects to the servers it finds, and never writes anything.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

from . import discovery
from .models import Finding, ScanResult, Server, Severity, TextDocument
from .rules import RULES, SERVER_CHECKS, TEXT_CHECKS, load_all

load_all()

INLINE_IGNORE = re.compile(r"kavach-ignore[:\s]+((?:KV\d{3}[,\s]*)+)", re.I)


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        pass
    try:
        return "~/" + str(path.resolve().relative_to(Path.home().resolve()))
    except ValueError:
        return str(path)


def scan(
    paths: Iterable[Path] = (),
    *,
    include_defaults: bool = False,
    ignore: Iterable[str] = (),
    min_severity: Severity = Severity.INFO,
) -> ScanResult:
    result = ScanResult()
    ignored = {r.upper() for r in ignore}
    roots = list(paths) + (discovery.default_config_paths() if include_defaults else [])

    for path in discovery.iter_candidate_files(roots):
        shown = display_path(path)
        try:
            text = discovery.read_text(path)
        except (OSError, ValueError) as exc:
            result.errors.append(f"{shown}: {exc}")
            continue

        findings = (
            _scan_text_file(shown, text) if discovery.is_text_document(path)
            else _scan_json_file(shown, path, text, result)
        )
        if findings is None:
            continue
        result.files_scanned.append(shown)
        local_ignore = _inline_ignores(text)
        for f in findings:
            if f.rule.id in ignored or f.rule.id in local_ignore:
                continue
            if f.effective_severity < min_severity:
                continue
            if f.line is None:
                f.line = _locate_line(text, f)
            result.findings.append(f)

    result.findings = _dedupe(result.findings)
    result.findings.sort(key=lambda f: (-f.effective_severity, f.file, f.line or 0, f.rule.id))
    return result


def _scan_text_file(shown: str, text: str) -> list[Finding]:
    doc = TextDocument(file=shown, location="", text=text, line_offset=1)
    return [f for check in TEXT_CHECKS for f in check(doc)]


def _scan_json_file(shown: str, path: Path, text: str, result: ScanResult) -> list[Finding] | None:
    try:
        data = discovery.loads_jsonc(text)
    except (json.JSONDecodeError, ValueError) as exc:
        if path.name in discovery.CONFIG_NAMES:
            result.errors.append(f"{shown}: not valid JSON ({exc})")
        return None

    servers = discovery.extract_servers(data, shown)
    is_manifest = isinstance(data, dict) and isinstance(data.get("tools"), list)
    if not servers and not is_manifest:
        return None  # an unrelated JSON file, such as package.json

    findings: list[Finding] = []
    for server in servers:
        result.servers.append(server)
        for check in SERVER_CHECKS:
            findings.extend(f for f in check(server) if f.rule.id not in server.ignore)

    for doc in discovery.extract_descriptions(data, shown):
        findings.extend(f for check in TEXT_CHECKS for f in check(doc))
    return findings


def _inline_ignores(text: str) -> set[str]:
    ids: set[str] = set()
    for m in INLINE_IGNORE.finditer(text):
        ids.update(i.upper() for i in re.findall(r"KV\d{3}", m.group(1), re.I))
    return ids


def _locate_line(text: str, finding: Finding) -> int | None:
    """Best-effort line number for a JSON finding, so SARIF annotations land on the right line."""
    keys = [k for k in finding.location.split("/") if k and not k.isdigit()]
    needles = [f'"{k}"' for k in reversed(keys)]
    evidence = finding.evidence.split("...")[0].strip()
    if evidence and len(evidence) >= 6 and "*" not in evidence:
        needles.insert(0, evidence[:40])
    for needle in needles:
        idx = text.find(needle)
        if idx >= 0:
            return text.count("\n", 0, idx) + 1
    return None


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule.id, f.file, f.location, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan_server(server: Server) -> list[Finding]:
    """Run every server rule against one in-memory server definition (used by the API and tests)."""
    return [f for check in SERVER_CHECKS for f in check(server) if f.rule.id not in server.ignore]


def scan_text(text: str, file: str = "<text>") -> list[Finding]:
    """Run every text rule against a string, such as a tool description fetched at runtime."""
    return _scan_text_file(file, text)


__all__ = ["scan", "scan_server", "scan_text", "RULES"]
