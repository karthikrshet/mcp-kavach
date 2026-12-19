from __future__ import annotations

import pytest

from kavach.rules.supply_chain import split_name_version
from kavach.scanner import scan_server


def ids(findings):
    return sorted(f.rule.id for f in findings)


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "@modelcontextprotocol/server-github"]),
    ("npx", ["-y", "@modelcontextprotocol/server-github@latest"]),
    ("npx", ["@modelcontextprotocol/server-github@^1.2.0"]),
    ("uvx", ["mcp-server-fetch"]),
    ("uvx", ["mcp-server-fetch>=1.0"]),
    ("pnpm", ["dlx", "@playwright/mcp"]),
    ("pipx", ["run", "mcp-server-time"]),
    ("bunx", ["@upstash/context7-mcp"]),
])
def test_unpinned_packages(server, command, args):
    assert ids(scan_server(server(command=command, args=args))) == ["KV101"]


@pytest.mark.parametrize("command,args", [
    ("npx", ["-y", "@modelcontextprotocol/server-github@2025.4.8"]),
    ("npx", ["-y", "@playwright/mcp@0.0.41"]),
    ("uvx", ["mcp-server-fetch==2025.4.7"]),
    ("uvx", ["--from", "mcp-server-git==0.6.2", "mcp-server-git"]),
    ("npx", ["./local/server.js"]),
    ("node", ["build/index.js"]),
    ("python", ["-m", "my_server"]),
])
def test_pinned_or_local_is_clean(server, command, args):
    assert scan_server(server(command=command, args=args)) == []


@pytest.mark.parametrize("name", [
    "@modelcontextprotocol/server-filesytem",
    "@modelcontextprotoco/server-github",
    "@playwrigth/mcp",
    "mcp-server-fecth",
])
def test_typosquats(server, name):
    found = ids(scan_server(server(command="npx", args=[f"{name}@1.0.0"])))
    if name.startswith("mcp-"):
        found = ids(scan_server(server(command="uvx", args=[f"{name}==1.0.0"])))
    assert found == ["KV102"]


def test_exact_known_name_is_not_a_typosquat(server):
    assert scan_server(server(command="npx", args=["@modelcontextprotocol/server-memory@2025.4.25"])) == []


@pytest.mark.parametrize("image,flagged", [
    ("mcp/github", True),
    ("mcp/github:latest", True),
    ("ghcr.io/org/server:1.4.2", False),
    ("ghcr.io/org/server@sha256:" + "a" * 64, False),
    ("localhost:5000/server", True),
])
def test_container_images(server, image, flagged):
    found = ids(scan_server(server(command="docker", args=["run", "-i", "--rm", "-e", "X=1", image])))
    assert (found == ["KV103"]) is flagged


@pytest.mark.parametrize("eco,spec,expected", [
    ("npm", "@scope/pkg@1.2.3", ("@scope/pkg", "1.2.3")),
    ("npm", "@scope/pkg", ("@scope/pkg", None)),
    ("npm", "pkg@latest", ("pkg", "latest")),
    ("pypi", "pkg==1.0", ("pkg", "1.0")),
    ("pypi", "pkg", ("pkg", None)),
])
def test_split_name_version(eco, spec, expected):
    assert split_name_version(eco, spec) == expected
