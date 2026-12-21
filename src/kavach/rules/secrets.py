"""KV001-KV002: credentials written directly into agent configs."""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import parse_qsl, urlsplit

from ..models import Finding, Rule, Server, Severity, TextDocument
from . import redact, register, server_check, text_check

KV001 = register(Rule(
    id="KV001",
    title="Hardcoded secret in MCP config",
    severity=Severity.HIGH,
    description=(
        "A credential is stored in plain text in an agent config file. These files are "
        "commonly synced to dotfile repos, shared in screenshots, and readable by every "
        "other MCP server and extension running as the same user."
    ),
    remediation=(
        "Move the value to your OS keychain or a secrets manager and reference it via an "
        "environment variable (for example \"${GITHUB_TOKEN}\" or VS Code \"${input:token}\"). "
        "Rotate the exposed credential."
    ),
))

KV002 = register(Rule(
    id="KV002",
    title="Secret passed in a URL query string",
    severity=Severity.HIGH,
    description=(
        "Tokens in URLs end up in proxy logs, server access logs and browser history."
    ),
    remediation="Send the credential in an Authorization header backed by an environment variable.",
))

# Provider patterns: a match is near-certain to be a live credential, so it is critical.
PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Stripe live key", re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("Razorpay live key", re.compile(r"rzp_live_[A-Za-z0-9]{14,}")),
    ("Hugging Face token", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("JSON Web Token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Database URL with password", re.compile(r"\b[a-z][a-z0-9+.-]*://[^:/\s@]+:[^@/\s]{3,}@[^\s]+", re.I)),
]

SENSITIVE_KEY = re.compile(r"(api[_-]?key|token|secret|passw(or)?d|credential|auth|private[_-]?key|access[_-]?key)", re.I)
# Values that are references or placeholders, not secrets.
REFERENCE = re.compile(
    r"^(\$\{\{[^}]+\}\}|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|op://.+|vault:.+|env:.+)$", re.I
)
PLACEHOLDER = re.compile(r"(your[_-]|<.*>|\bxxx+|changeme|example|placeholder|redacted|\*{3,}|^\.\.\.$)", re.I)


def _is_reference(value: str) -> bool:
    v = value.strip()
    return not v or bool(REFERENCE.match(v)) or bool(PLACEHOLDER.search(v))


def _scan_value(value: str) -> tuple[str, str] | None:
    for label, pattern in PROVIDER_PATTERNS:
        m = pattern.search(value)
        if m:
            return label, m.group(0)
    return None


@server_check
def check_secrets(server: Server) -> Iterator[Finding]:
    fields: list[tuple[str, str, str]] = []  # (pointer, key, value)
    fields += [(f"{server.pointer}/env/{k}", k, v) for k, v in server.env.items()]
    fields += [(f"{server.pointer}/headers/{k}", k, v) for k, v in server.headers.items()]
    fields += [(f"{server.pointer}/args/{i}", "", a) for i, a in enumerate(server.args)]
    if server.url:
        fields.append((f"{server.pointer}/url", "", server.url))

    for pointer, key, value in fields:
        hit = _scan_value(value)
        if hit:
            label, secret = hit
            yield Finding(
                rule=KV001, file=server.file, location=pointer, severity=Severity.CRITICAL,
                message=f"{label} hardcoded in server '{server.name}'",
                evidence=redact(secret),
            )
            continue
        if key and SENSITIVE_KEY.search(key) and not _is_reference(value) and len(value.strip()) >= 8:
            secret = value.split(" ", 1)[-1] if key.lower() == "authorization" else value
            if _is_reference(secret):
                continue
            yield Finding(
                rule=KV001, file=server.file, location=pointer,
                message=f"'{key}' for server '{server.name}' holds a literal value instead of a reference",
                evidence=redact(secret),
            )

    if server.url:
        query = urlsplit(server.url).query
        for name, val in parse_qsl(query, keep_blank_values=False):
            if SENSITIVE_KEY.search(name) and not _is_reference(val):
                yield Finding(
                    rule=KV002, file=server.file, location=f"{server.pointer}/url",
                    message=f"query parameter '{name}' on server '{server.name}' carries a credential",
                    evidence=redact(val),
                )


@text_check
def check_text_secrets(doc: TextDocument) -> Iterator[Finding]:
    """Skill files and tool manifests get committed and shared; catch keys pasted into them."""
    hit = _scan_value(doc.text)
    if hit and not hit[0].startswith("Database URL"):
        label, secret = hit
        line = doc.line_offset + doc.text.count("\n", 0, doc.text.find(secret)) if doc.line_offset else None
        yield Finding(
            rule=KV001, file=doc.file, location=doc.location, line=line, severity=Severity.CRITICAL,
            message=f"{label} pasted into agent-facing text", evidence=redact(secret),
        )
