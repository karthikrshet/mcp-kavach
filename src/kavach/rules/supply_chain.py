"""KV101-KV103: what code actually runs when the agent starts a server."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Finding, Rule, Server, Severity
from . import register, server_check

KV101 = register(Rule(
    id="KV101",
    title="Unpinned MCP server package",
    severity=Severity.MEDIUM,
    description=(
        "The server is fetched by a package runner (npx, uvx, bunx, pnpm dlx, pipx) without "
        "a fixed version. Every agent start pulls whatever was published last, so a hijacked "
        "maintainer account or malicious release runs on your machine with no review."
    ),
    remediation="Pin an exact version, for example \"@modelcontextprotocol/server-github@2025.4.8\" or \"mcp-server-fetch==2025.4.7\".",
))

KV102 = register(Rule(
    id="KV102",
    title="Possible typosquatted MCP package",
    severity=Severity.HIGH,
    description=(
        "The package name is one or two characters away from a well-known MCP server. "
        "Typosquatting is the most common way malicious packages reach developers."
    ),
    remediation="Check the exact package name and publisher on the registry before running it.",
))

KV103 = register(Rule(
    id="KV103",
    title="Unpinned container image",
    severity=Severity.MEDIUM,
    description="The server runs a Docker image with no tag, the 'latest' tag, or no digest.",
    remediation="Pin the image by digest, for example \"ghcr.io/org/server@sha256:...\".",
))

RUNNERS: dict[str, str] = {"npx": "npm", "bunx": "npm", "uvx": "pypi", "pipx": "pypi"}
TWO_WORD_RUNNERS: dict[tuple[str, str], str] = {
    ("pnpm", "dlx"): "npm", ("yarn", "dlx"): "npm", ("pipx", "run"): "pypi", ("bun", "x"): "npm",
}
FLAGS_WITH_VALUE = {"-p", "--package", "--from", "--python", "--with", "--registry", "--index-url"}

KNOWN_PACKAGES = [
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/inspector",
    "@playwright/mcp",
    "@upstash/context7-mcp",
    "@supabase/mcp-server-supabase",
    "@notionhq/notion-mcp-server",
    "@stripe/mcp",
    "mcp-server-fetch",
    "mcp-server-git",
    "mcp-server-time",
    "mcp-server-sqlite",
]


def _levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _package_spec(argv: list[str]) -> tuple[str, str, int] | None:
    """Return (ecosystem, spec, index) for the package a runner will execute."""
    if not argv:
        return None
    exe = re.split(r"[\\/]", argv[0])[-1].lower().removesuffix(".cmd").removesuffix(".exe")
    start, eco = None, None
    if exe in RUNNERS:
        start, eco = 1, RUNNERS[exe]
        if exe == "pipx" and len(argv) > 1 and argv[1] == "run":
            start = 2
    elif len(argv) > 1 and (exe, argv[1].lower()) in TWO_WORD_RUNNERS:
        start, eco = 2, TWO_WORD_RUNNERS[(exe, argv[1].lower())]
    if start is None or eco is None:
        return None
    i = start
    while i < len(argv):
        tok = argv[i]
        if tok in ("--from", "-p", "--package"):  # explicit package wins
            return (eco, argv[i + 1], i + 1) if i + 1 < len(argv) else None
        if tok in FLAGS_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return eco, tok, i
    return None


def split_name_version(eco: str, spec: str) -> tuple[str, str | None]:
    if eco == "npm":
        at = spec.rfind("@")
        if at > 0:
            return spec[:at], spec[at + 1:]
        return spec, None
    m = re.match(r"^([A-Za-z0-9_.\-\[\],]+?)\s*(==|@|>=|<=|~=|!=|>|<)\s*(.+)$", spec)
    if not m:
        return spec, None
    name, op, version = m.groups()
    # Only "==" and "@" pin an exact release; ranges are returned with their operator so they fail the check.
    return name, version if op in ("==", "@") else f"{op}{version}"


def _is_exact(eco: str, version: str | None) -> bool:
    if not version or version in {"latest", "next", "canary", "beta"}:
        return False
    if eco == "npm":
        return bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?", version))
    return bool(re.fullmatch(r"\d+(?:\.\d+)*(?:[ab]|rc|\.post|\.dev)?\d*", version))


@server_check
def check_packages(server: Server) -> Iterator[Finding]:
    found = _package_spec(server.argv)
    if found:
        eco, spec, index = found
        if spec.startswith((".", "/", "~", "file:", "git+", "http")):
            return  # local path or VCS reference: out of scope for registry pinning
        name, version = split_name_version(eco, spec)
        pointer = f"{server.pointer}/args/{index - 1}" if server.command else server.pointer
        if not _is_exact(eco, version):
            yield Finding(
                rule=KV101, file=server.file, location=pointer,
                message=f"server '{server.name}' runs '{spec}' from {eco} without an exact version",
                evidence=" ".join(server.argv)[:160],
            )
        lowered = name.lower()
        if lowered not in KNOWN_PACKAGES:
            for known in KNOWN_PACKAGES:
                d = _levenshtein(lowered, known)
                if 0 < d <= 2 and len(known) > 8:
                    yield Finding(
                        rule=KV102, file=server.file, location=pointer,
                        message=f"'{name}' looks like a misspelling of the well-known package '{known}'",
                        evidence=name,
                    )
                    break

    argv = server.argv
    if argv and re.split(r"[\\/]", argv[0])[-1].lower() in {"docker", "podman"} and "run" in argv:
        image = _docker_image(argv)
        if image and "@sha256:" not in image:
            tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else None
            if tag in (None, "latest"):
                yield Finding(
                    rule=KV103, file=server.file, location=f"{server.pointer}/args",
                    message=f"server '{server.name}' runs image '{image}' without a fixed tag or digest",
                    evidence=image,
                )


DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--mount", "--name", "-p", "--publish", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--env-file", "--entrypoint", "--cap-add", "--cap-drop",
    "--pid", "--platform", "-l", "--label", "--memory", "-m", "--cpus",
}


def _docker_image(argv: list[str]) -> str | None:
    i = argv.index("run") + 1
    while i < len(argv):
        tok = argv[i]
        if tok in DOCKER_VALUE_FLAGS:
            i += 2
        elif tok.startswith("-"):
            i += 1
        else:
            return tok
    return None
