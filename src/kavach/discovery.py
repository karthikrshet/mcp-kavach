"""Find and parse agent configuration files.

Supported sources
-----------------
* Claude Desktop      ``claude_desktop_config.json``        key ``mcpServers``
* Claude Code         ``.mcp.json`` / ``~/.claude.json``    key ``mcpServers`` (+ per-project)
* Cursor              ``.cursor/mcp.json``                  key ``mcpServers``
* Windsurf            ``.codeium/windsurf/mcp_config.json`` key ``mcpServers``
* VS Code             ``.vscode/mcp.json`` / settings.json  key ``servers`` / ``mcp.servers``
* Cline               ``cline_mcp_settings.json``           key ``mcpServers``
* Gemini CLI          ``.gemini/settings.json``             key ``mcpServers``
* Zed                 ``zed/settings.json``                 key ``context_servers``
* OpenAI Codex CLI    ``.codex/config.toml``                table ``mcp_servers`` (Python 3.11+)
* Continue            ``.continue/config.yaml`` / ``mcpServers/*.yaml|json``  ``mcpServers`` list (YAML needs PyYAML)
* JetBrains Junie     ``.junie/mcp/mcp.json``               key ``mcpServers``
* JetBrains AI / Air  ``options/*mcp*.json`` / ``~/.jetbrains/mcp/mcp.json``  key ``mcpServers`` (best effort)
* Skills and prompts  ``SKILL.md``, ``AGENTS.md``, ``CLAUDE.md``, ``.cursorrules``
* Tool manifests      any JSON with ``tools[].description``
"""

from __future__ import annotations

import json
import os
import platform
import re
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from .models import Server, TextDocument

MAX_FILE_BYTES = 2 * 1024 * 1024  # refuse to load anything larger: configs are small
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
CONFIG_NAMES = {
    "claude_desktop_config.json",
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    ".claude.json",
    "settings.json",
    "cline_mcp_settings.json",
}
TOML_NAMES = {"config.toml"}  # only inside a .codex directory, see is_toml_config()
CLINE_SETTINGS = Path("globalStorage") / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json"
TEXT_NAMES = {
    "skill.md", "agents.md", "claude.md", ".cursorrules", ".windsurfrules", "gemini.md",
    "copilot-instructions.md",  # GitHub Copilot, .github/copilot-instructions.md
}
# Folders whose Markdown files are instructions the agent reads.
RULE_DIRS = {
    (".continue", "rules"),   # Continue rules
    (".cursor", "rules"),     # Cursor project rules (.mdc and .md)
    (".junie",),              # Junie guidelines.md
    (".github", "instructions"),  # Copilot path-specific *.instructions.md
}


def default_config_paths() -> list[Path]:
    """Well-known per-user config locations for popular MCP clients."""
    home = Path.home()
    system = platform.system()
    paths = [
        home / ".claude.json",
        home / ".claude" / "skills",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".gemini" / "settings.json",
        home / ".codex" / "config.toml",
        home / ".continue" / "config.yaml",
        home / ".continue" / "config.json",
        home / ".junie" / "mcp" / "mcp.json",
        home / ".jetbrains" / "mcp" / "mcp.json",
        Path.cwd() / ".continue",
        Path.cwd() / ".junie",
        Path.cwd() / ".mcp.json",
        Path.cwd() / ".gemini" / "settings.json",
        Path.cwd() / ".cursor" / "mcp.json",
        Path.cwd() / ".vscode" / "mcp.json",
        Path.cwd() / ".claude" / "skills",
    ]
    if system == "Darwin":
        support = home / "Library" / "Application Support"
        paths += [
            support / "Claude" / "claude_desktop_config.json",
            support / "Code" / "User" / "settings.json",
            support / "Code" / "User" / CLINE_SETTINGS,
            home / ".config" / "zed" / "settings.json",
            *_jetbrains_mcp_files(support / "JetBrains"),
        ]
    elif system == "Windows":
        appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        paths += [
            appdata / "Claude" / "claude_desktop_config.json",
            appdata / "Code" / "User" / "settings.json",
            appdata / "Code" / "User" / CLINE_SETTINGS,
            appdata / "Zed" / "settings.json",
            *_jetbrains_mcp_files(appdata / "JetBrains"),
        ]
    else:
        xdg = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
        paths += [
            xdg / "Claude" / "claude_desktop_config.json",
            xdg / "Code" / "User" / "settings.json",
            xdg / "Code" / "User" / CLINE_SETTINGS,
            xdg / "zed" / "settings.json",
            *_jetbrains_mcp_files(xdg / "JetBrains"),
        ]
    return [p for p in paths if p.exists()]


def _jetbrains_mcp_files(root: Path) -> list[Path]:
    """JetBrains AI Assistant keeps MCP servers in each IDE's options folder (e.g. IntelliJIdea2026.2/options)."""
    try:
        return sorted(p for p in root.glob("*/options/*.json") if "mcp" in p.name.lower())
    except OSError:
        return []


def iter_candidate_files(paths: Iterable[Path]) -> Iterator[Path]:
    seen: set[Path] = set()
    for root in paths:
        root = root.expanduser()
        if root.is_file():
            candidates: Iterable[Path] = [root]
        elif root.is_dir():
            candidates = _walk(root)
        else:
            continue
        for path in candidates:
            try:
                resolved = path.resolve()
            except OSError:
                continue
            if resolved not in seen:
                seen.add(resolved)
                yield path


def _walk(root: Path) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            lower = name.lower()
            path = Path(dirpath) / name
            if (lower in TEXT_NAMES or name in CONFIG_NAMES or lower.endswith(".json")
                    or is_toml_config(path) or is_yaml_config(path) or is_text_document(path)):
                yield path


def is_toml_config(path: Path) -> bool:
    """Codex CLI keeps MCP servers in ~/.codex/config.toml."""
    return path.name in TOML_NAMES and path.parent.name == ".codex"


def loads_toml(text: str) -> Any:
    """Parse TOML with the standard library (Python 3.11+). Older Pythons skip TOML configs."""
    if sys.version_info >= (3, 11):
        import tomllib

        return tomllib.loads(text)
    raise ValueError("TOML configs need Python 3.11 or newer")


def is_yaml_config(path: Path) -> bool:
    """Continue: ~/.continue/config.yaml and one block file per server in .continue/mcpServers/."""
    if path.suffix.lower() not in {".yaml", ".yml"}:
        return False
    parent = path.parent
    return (parent.name == ".continue" and path.stem == "config") or (
        parent.name == "mcpServers" and parent.parent.name == ".continue"
    )


def loads_yaml(text: str) -> Any:
    """Parse YAML with PyYAML's safe loader when it is installed (pip install 'mcp-kavach[yaml]').

    PyYAML stays optional so the core scanner keeps zero runtime dependencies. safe_load builds
    only plain data: it never constructs Python objects from tags, so a hostile file cannot run code.
    """
    try:
        import yaml
    except ImportError as exc:
        raise ValueError("YAML configs need PyYAML: pip install 'mcp-kavach[yaml]'") from exc
    return yaml.safe_load(text)


def is_text_document(path: Path) -> bool:
    lower = path.name.lower()
    if lower in TEXT_NAMES:
        return True
    if not lower.endswith((".md", ".mdc")):
        return False
    if "skill" in str(path).lower():
        return True
    parts = tuple(path.parent.parts)
    return any(parts[-len(d):] == d for d in RULE_DIRS)


def read_text(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"file is larger than {MAX_FILE_BYTES // 1024} KiB, skipped")
    return path.read_text(encoding="utf-8", errors="replace")


_JSONC_COMMENT = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")


def loads_jsonc(text: str) -> Any:
    """Parse JSON that may contain // or /* */ comments and trailing commas (VS Code style)."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        stripped = _JSONC_COMMENT.sub(lambda m: m.group(1) or "", text)
        return json.loads(_TRAILING_COMMA.sub(r"\1", stripped))


def extract_servers(data: Any, file: str) -> list[Server]:
    """Pull every MCP server definition out of a parsed config, whatever its client."""
    servers: list[Server] = []
    if not isinstance(data, dict):
        return servers

    def collect(block: Any, pointer: str) -> None:
        if isinstance(block, list):  # Continue: a list of servers, each with its own name
            for i, spec in enumerate(block):
                if isinstance(spec, dict):
                    name = str(spec.get("name") or f"server-{i}")
                    servers.append(_to_server(name, spec, file, f"{pointer}/{i}"))
            return
        if not isinstance(block, dict):
            return
        for name, spec in block.items():
            if isinstance(spec, dict):
                servers.append(_to_server(str(name), spec, file, f"{pointer}/{name}"))

    collect(data.get("mcpServers"), "/mcpServers")
    collect(data.get("servers"), "/servers")
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        collect(mcp.get("servers"), "/mcp/servers")
    collect(data.get("mcp.servers"), "/mcp.servers")
    collect(data.get("mcp_servers"), "/mcp_servers")  # Codex CLI (TOML)
    collect(data.get("context_servers"), "/context_servers")  # Zed
    experimental = data.get("experimental")
    if isinstance(experimental, dict):  # Continue's deprecated config.json
        legacy = experimental.get("modelContextProtocolServers")
        if isinstance(legacy, list):
            flat = [{**(s.get("transport") or {}), "name": s.get("name")} if isinstance(s, dict) else s for s in legacy]
            collect(flat, "/experimental/modelContextProtocolServers")
    projects = data.get("projects")
    if isinstance(projects, dict):  # ~/.claude.json keeps per-project servers
        for proj, cfg in projects.items():
            if isinstance(cfg, dict):
                collect(cfg.get("mcpServers"), f"/projects/{proj}/mcpServers")
    return servers


def _to_server(name: str, spec: dict[str, Any], file: str, pointer: str) -> Server:
    def str_map(value: Any) -> dict[str, str]:
        return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}

    command = spec.get("command")
    args = spec.get("args") or []
    env = spec.get("env")
    if isinstance(command, dict):  # Zed: "command": {"path": ..., "args": [...], "env": {...}}
        args = command.get("args") or args
        env = command.get("env") or env
        command = command.get("path")
    ignore = spec.get("x-kavach-ignore") or []
    return Server(
        name=name,
        file=file,
        pointer=pointer,
        command=str(command) if command is not None else None,
        args=[str(a) for a in args] if isinstance(args, list) else [str(args)],
        env=str_map(env),
        url=str(spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or "") or None,
        headers=str_map(spec.get("headers")),
        transport=spec.get("type") or spec.get("transport"),
        ignore={str(i).upper() for i in ignore} if isinstance(ignore, list) else set(),
        raw=spec,
    )


DESCRIPTION_KEYS = {"description", "instructions", "prompt", "systemPrompt"}
MAX_JSON_DEPTH = 64  # real configs and manifests are a handful of levels deep


def extract_descriptions(data: Any, file: str, pointer: str = "") -> list[TextDocument]:
    """Every ``description`` / ``instructions`` string in a JSON tree: these are read by the model."""
    return walk_descriptions(data, file, pointer)[0]


def walk_descriptions(data: Any, file: str, pointer: str = "") -> tuple[list[TextDocument], bool]:
    """Like :func:`extract_descriptions`, and also report whether the depth cap cut anything off.

    Iterative with a depth cap, so a hostile file cannot exhaust the interpreter's stack. The
    caller must surface truncation: text hidden below the cap would otherwise go unscanned.
    """
    docs: list[TextDocument] = []
    truncated = False
    stack: list[tuple[Any, str, int]] = [(data, pointer, 0)]
    while stack:
        node, ptr, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            truncated = truncated or isinstance(node, (dict, list, str))
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                child = f"{ptr}/{key}"
                if key in DESCRIPTION_KEYS and isinstance(value, str):
                    docs.append(TextDocument(file=file, location=child, text=value))
                else:
                    stack.append((value, child, depth + 1))
        elif isinstance(node, list):
            stack.extend((item, f"{ptr}/{i}", depth + 1) for i, item in enumerate(node))
    docs.sort(key=lambda d: d.location)
    return docs, truncated
