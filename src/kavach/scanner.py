"""Orchestrates discovery, parsing and rule execution.

The scanner is read-only by design: it opens files, it never runs the commands it
finds, never connects to the servers it finds, and never writes anything.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path

from . import discovery
from .models import Finding, ScanResult, Server, Severity, TextDocument
from .rules import CONFIG_CHECKS, RULES, SERVER_CHECKS, TEXT_CHECKS, load_all, run_checks

load_all()

INLINE_IGNORE = re.compile(r"kavach-ignore[:\s]+((?:KV\d{3}[,\s]*)+)", re.I)


def display_path(path: Path) -> str:
    """A short path with forward slashes, so reports and SARIF are identical on every OS."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        pass
    try:
        return "~/" + path.resolve().relative_to(Path.home().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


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

        try:
            findings = (
                _scan_text_file(shown, text, result.errors) if discovery.is_text_document(path)
                else _scan_json_file(shown, path, text, result)
            )
        except (RecursionError, MemoryError) as exc:
            # One hostile file must never stop the scan of every other file.
            result.errors.append(f"{shown}: skipped, input too deeply nested or too large ({type(exc).__name__})")
            continue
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
                f.line = locate_line(text, f)
            result.findings.append(f)

    result.findings = _dedupe(result.findings)
    result.findings.sort(key=lambda f: (f.file, -f.effective_severity, f.line or 0, f.rule.id))
    return result


def _scan_text_file(shown: str, text: str, errors: list[str] | None = None) -> list[Finding]:
    doc = TextDocument(file=shown, location="", text=text, line_offset=1)
    return run_checks(TEXT_CHECKS, doc, errors=errors if errors is not None else [])


def _scan_json_file(shown: str, path: Path, text: str, result: ScanResult) -> list[Finding] | None:
    is_toml = discovery.is_toml_config(path)
    is_yaml = discovery.is_yaml_config(path)
    kind = "TOML" if is_toml else "YAML" if is_yaml else "JSON"
    try:
        if is_toml:
            data = discovery.loads_toml(text)
        elif is_yaml:
            data = discovery.loads_yaml(text)
        else:
            data = discovery.loads_jsonc(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:  # TOML and YAML errors are ValueErrors
        if path.name in discovery.CONFIG_NAMES or is_toml or is_yaml:
            detail = str(exc) if "PyYAML" in str(exc) else f"not valid {kind} ({exc})"
            result.errors.append(f"{shown}: {detail}")
        return None
    except Exception as exc:  # noqa: BLE001 - PyYAML raises its own YAMLError, which is not a ValueError
        result.errors.append(f"{shown}: not valid {kind} ({type(exc).__name__})")
        return None

    servers = discovery.extract_servers(data, shown)
    is_manifest = isinstance(data, dict) and isinstance(data.get("tools"), list)
    findings: list[Finding] = run_checks(CONFIG_CHECKS, data, shown, errors=result.errors)
    if not servers and not is_manifest and not findings:
        return None  # an unrelated JSON file, such as package.json

    for server in servers:
        result.servers.append(server)
        findings.extend(
            f for f in run_checks(SERVER_CHECKS, server, errors=result.errors) if f.rule.id not in server.ignore
        )

    docs, truncated = discovery.walk_descriptions(data, shown)
    for doc in docs:
        findings.extend(run_checks(TEXT_CHECKS, doc, errors=result.errors))
    if truncated:
        result.errors.append(
            f"{shown}: content nested deeper than {discovery.MAX_JSON_DEPTH} levels was not scanned"
        )
    return findings


def _inline_ignores(text: str) -> set[str]:
    ids: set[str] = set()
    for m in INLINE_IGNORE.finditer(text):
        ids.update(i.upper() for i in re.findall(r"KV\d{3}", m.group(1), re.I))
    return ids


def locate_line(text: str, finding: Finding) -> int | None:
    """Best-effort line number for a JSON finding, so SARIF annotations land on the right line.

    Walks the JSON pointer key by key through the raw text, then looks for the evidence
    close to where the pointer ended.
    """
    pos, found = 0, False
    for key in (k for k in finding.location.split("/") if k and not k.isdigit()):
        j = text.find(f'"{key}"', pos)
        if j >= 0:
            pos, found = j, True
    evidence = finding.evidence.split("...")[0].strip()
    if evidence and "*" not in evidence:
        for needle in (evidence[:40], evidence.split()[-1][:40]):
            j = text.find(needle, pos)
            if j >= 0 and (not found or j - pos < 4000):
                return text.count("\n", 0, j) + 1
    return text.count("\n", 0, pos) + 1 if found else None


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
    return [f for f in run_checks(SERVER_CHECKS, server, errors=[]) if f.rule.id not in server.ignore]


def scan_text(text: str, file: str = "<text>") -> list[Finding]:
    """Run every text rule against a string, such as a tool description fetched at runtime."""
    return _scan_text_file(file, text)


__all__ = ["scan", "scan_server", "scan_text", "RULES"]
