from __future__ import annotations

import pytest

from kavach.models import Severity
from kavach.rules import redact
from kavach.scanner import scan_server, scan_text

from .conftest import fake


def ids(findings):
    return [f.rule.id for f in findings]


@pytest.mark.parametrize("token", [
    fake("sk-ant-api03-", "a" * 40),
    fake("ghp_", "A1b2" * 9),
    fake("AKIA", "ABCDEFGHIJKLMNOP"),
    fake("xoxb-", "1234567890-abcdefghij"),
    fake("rzp_live_", "AbCdEfGhIjKlMn"),
    fake("hf_", "a" * 34),
])
def test_provider_tokens_are_critical(server, token):
    findings = scan_server(server(env={"SOME_VAR": token}))
    assert ids(findings) == ["KV001"]
    assert findings[0].effective_severity == Severity.CRITICAL
    assert token not in findings[0].evidence


def test_generic_secret_key_with_literal_value(server):
    findings = scan_server(server(env={"API_KEY": "a-very-literal-value"}))
    assert ids(findings) == ["KV001"]
    assert findings[0].effective_severity == Severity.HIGH


@pytest.mark.parametrize("value", [
    "${GITHUB_TOKEN}", "$GITHUB_TOKEN", "${input:token}", "${env:TOKEN}", "%TOKEN%",
    "op://vault/item/field", "<your-api-key>", "YOUR_API_KEY_HERE", "", "short",
])
def test_references_and_placeholders_are_ignored(server, value):
    assert scan_server(server(env={"GITHUB_TOKEN": value})) == []


def test_bearer_header_reference_is_ignored(server):
    assert scan_server(server(url="https://x.example.com", headers={"Authorization": "Bearer ${TOKEN}"})) == []


def test_bearer_header_literal_is_flagged(server):
    findings = scan_server(server(url="https://x.example.com", headers={"Authorization": "Bearer abcdefgh12345678"}))
    assert "KV001" in ids(findings)


def test_token_in_url_query(server):
    findings = scan_server(server(url="https://x.example.com/sse?token=abcdef123456"))
    assert "KV002" in ids(findings)


def test_database_url_in_args(server):
    findings = scan_server(server(command="uvx", args=["pg-mcp==1.0.0", "postgres://u:supersecret@h/db"]))
    assert "KV001" in ids(findings)


def test_secret_pasted_into_skill_text():
    findings = scan_text("Use this key: " + fake("sk-ant-api03-", "b" * 40))
    assert "KV001" in ids(findings)


def test_redact_never_reveals_full_value():
    secret = "abcdefghijklmnopqrstuvwxyz"
    out = redact(secret)
    assert out.startswith("abcd") and "qrst" not in out and "26 chars" in out
    assert redact("short") == "*****"


@pytest.mark.parametrize("value", ["${{ secrets.API_TOKEN }}", "${{secrets.X}}", "${{ inputs.token }}"])
def test_double_brace_templates_are_references(server, value):
    assert scan_server(server(env={"API_TOKEN": value})) == []
