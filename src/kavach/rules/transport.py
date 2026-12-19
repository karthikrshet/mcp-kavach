"""KV201-KV202: how the agent talks to remote MCP servers."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from urllib.parse import urlsplit

from ..models import Finding, Rule, Server, Severity
from . import register, server_check

KV201 = register(Rule(
    id="KV201",
    title="Remote MCP server over plain HTTP",
    severity=Severity.HIGH,
    description=(
        "Tool calls, tool results and any bearer token travel unencrypted. Anyone on the "
        "network path can read them or inject tool descriptions that steer the agent."
    ),
    remediation="Use an https:// endpoint. Plain http is only acceptable for localhost.",
))

KV202 = register(Rule(
    id="KV202",
    title="Remote MCP server without authentication",
    severity=Severity.LOW,
    description=(
        "A non-local server is configured with no Authorization header and no credential "
        "in its environment. Either the server is open to anyone, or authentication happens "
        "out of band (OAuth). Worth confirming which."
    ),
    remediation="Confirm the server uses OAuth, or add an Authorization header backed by an environment variable.",
))


def _is_local(host: str | None) -> bool:
    if not host:
        return True
    if host in {"localhost", "host.docker.internal"} or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


KV203 = register(Rule(
    id="KV203",
    title="TLS certificate checks disabled",
    severity=Severity.HIGH,
    description=(
        "The server runs with certificate verification turned off (for example "
        "NODE_TLS_REJECT_UNAUTHORIZED=0 or curl --insecure). Every HTTPS call it makes, including "
        "calls carrying your tokens, can be intercepted by anyone on the network path."
    ),
    remediation="Remove the setting. For a private CA, point NODE_EXTRA_CA_CERTS or SSL_CERT_FILE at it instead.",
))

INSECURE_ENV = {
    "NODE_TLS_REJECT_UNAUTHORIZED": {"0", "false"},
    "PYTHONHTTPSVERIFY": {"0", "false"},
    "GIT_SSL_NO_VERIFY": {"1", "true", "yes"},
    "NPM_CONFIG_STRICT_SSL": {"0", "false"},
    "UV_INSECURE_HOST": None,  # any value: uv skips verification for these hosts
    "PIP_TRUSTED_HOST": None,
}
INSECURE_ARGS = {"--insecure", "--no-check-certificate", "--disable-ssl-verification", "--ignore-certificate-errors"}


@server_check
def check_tls_verification(server: Server) -> Iterator[Finding]:
    for key, value in server.env.items():
        bad = INSECURE_ENV.get(key.upper(), ...)
        if bad is ... or not value.strip():
            continue
        if bad is None or value.strip().lower() in bad:
            yield Finding(
                rule=KV203, file=server.file, location=f"{server.pointer}/env/{key}",
                message=f"server '{server.name}' sets {key}={value.strip()}", evidence=f"{key}={value.strip()}",
            )
    for i, arg in enumerate(server.args):
        if arg.lower() in INSECURE_ARGS:
            yield Finding(
                rule=KV203, file=server.file, location=f"{server.pointer}/args/{i}",
                message=f"server '{server.name}' is started with {arg}", evidence=" ".join(server.argv)[:160],
            )


@server_check
def check_transport(server: Server) -> Iterator[Finding]:
    if not server.url:
        return
    parts = urlsplit(server.url)
    host = parts.hostname
    if parts.scheme in {"http", "ws"} and not _is_local(host):
        yield Finding(
            rule=KV201, file=server.file, location=f"{server.pointer}/url",
            message=f"server '{server.name}' connects to {host} without TLS",
            evidence=f"{parts.scheme}://{host}{parts.path}",
        )
    if not _is_local(host):
        has_auth = any(k.lower() in {"authorization", "x-api-key", "api-key"} for k in server.headers)
        if not has_auth and not server.env and "oauth" not in str(server.raw).lower():
            yield Finding(
                rule=KV202, file=server.file, location=f"{server.pointer}/url",
                message=f"remote server '{server.name}' at {host} has no configured authentication",
                evidence=f"{parts.scheme}://{host}",
            )
