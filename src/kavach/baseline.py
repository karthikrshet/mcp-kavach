"""Baselines: accept today's findings once, then fail CI only on new ones.

A baseline is a small JSON file committed to the repository. It stores each finding's
fingerprint (rule, file, JSON pointer and message, hashed) plus enough context for a
reviewer to read it. It never stores evidence, so it cannot leak a secret.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .models import ScanResult

FORMAT_VERSION = 1


class BaselineError(ValueError):
    pass


def write(path: Path, result: ScanResult) -> int:
    entries = sorted(
        (
            {"fingerprint": f.fingerprint, "rule_id": f.rule.id, "file": f.file, "message": f.message}
            for f in result.findings
        ),
        key=lambda e: (e["file"], e["rule_id"], e["message"]),
    )
    payload = {"tool": "mcp-kavach", "version": __version__, "format": FORMAT_VERSION, "findings": entries}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def load(path: Path) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"baseline file not found: {path}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT_VERSION or not isinstance(data.get("findings"), list):
        raise BaselineError(f"{path} is not an mcp-kavach baseline (format {FORMAT_VERSION})")
    return {str(e["fingerprint"]) for e in data["findings"] if isinstance(e, dict) and "fingerprint" in e}


def apply(result: ScanResult, known: set[str]) -> None:
    """Drop findings already in the baseline, keeping a count so the report can say so."""
    kept = [f for f in result.findings if f.fingerprint not in known]
    result.baselined = len(result.findings) - len(kept)
    result.findings = kept
