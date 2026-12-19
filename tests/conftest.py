from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from kavach.models import Server

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def fake(prefix: str, body: str) -> str:
    """Build a token-shaped string at runtime so no credential-like literal lives in the repo."""
    return prefix + body


@pytest.fixture
def server() -> Callable[..., Server]:
    def make(name: str = "test", **kwargs: Any) -> Server:
        return Server(name=name, file="mcp.json", pointer=f"/mcpServers/{name}", **kwargs)
    return make


@pytest.fixture
def write_config(tmp_path: Path) -> Callable[[dict[str, Any], str], Path]:
    def write(data: dict[str, Any], name: str = ".mcp.json") -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path
    return write
