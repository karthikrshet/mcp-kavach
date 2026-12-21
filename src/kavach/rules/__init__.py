"""Rule registry.

Every rule is a pure function that receives a normalised input (a ``Server`` or a
``TextDocument``) and yields ``Finding`` objects. Rules never touch the network,
never execute anything they inspect, and never print secrets: evidence passes
through :func:`redact` first.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterable
from typing import Any

from ..models import Finding, Rule, Server, TextDocument

ServerCheck = Callable[[Server], Iterable[Finding]]
TextCheck = Callable[[TextDocument], Iterable[Finding]]
ConfigCheck = Callable[[Any, str], Iterable[Finding]]  # (parsed config, display path)

RULES: dict[str, Rule] = {}
SERVER_CHECKS: list[ServerCheck] = []
TEXT_CHECKS: list[TextCheck] = []
CONFIG_CHECKS: list[ConfigCheck] = []


CORE_RULE_ID = re.compile(r"^KV\d{3}$")
PLUGIN_RULE_ID = re.compile(r"^[A-Z][A-Z0-9]{1,9}\d{3}$")  # e.g. ACME001; the KV prefix is reserved

# Name of the plugin being loaded, or None while core rules load. Set by kavach.plugins.
_current_source: str | None = None


def register(rule: Rule) -> Rule:
    if _current_source is None:
        if not CORE_RULE_ID.match(rule.id):
            raise ValueError(f"core rule id {rule.id!r} must look like KV123")
    else:
        if rule.id.startswith("KV") or not PLUGIN_RULE_ID.match(rule.id):
            raise ValueError(
                f"plugin rule id {rule.id!r} must be 2-10 capitals or digits then 3 digits (e.g. ACME001), "
                "and must not start with KV, which is reserved for built-in rules"
            )
        rule.source = _current_source
    if rule.id in RULES:
        raise ValueError(f"duplicate rule id {rule.id} (already defined by {RULES[rule.id].source})")
    RULES[rule.id] = rule
    return rule


def _tag(fn: Any) -> None:
    with contextlib.suppress(AttributeError, TypeError):  # builtins and partials may refuse attributes
        fn._kavach_source = _current_source or "mcp-kavach"


def server_check(fn: ServerCheck) -> ServerCheck:
    _tag(fn)
    SERVER_CHECKS.append(fn)
    return fn


def text_check(fn: TextCheck) -> TextCheck:
    _tag(fn)
    TEXT_CHECKS.append(fn)
    return fn


def run_checks(checks: Iterable[Callable[..., Iterable[Finding]]], *args: Any, errors: list[str]) -> list[Finding]:
    """Run each check in isolation: one broken rule, typically from a plugin, cannot stop a scan."""
    findings: list[Finding] = []
    for check in checks:
        try:
            findings.extend(check(*args))
        except Exception as exc:  # noqa: BLE001 - any failure in a rule is reported, never fatal
            source = getattr(check, "_kavach_source", "mcp-kavach")
            name = getattr(check, "__qualname__", repr(check))
            errors.append(f"rule check {name} from {source} failed: {type(exc).__name__}: {exc}")
    return findings


def config_check(fn: ConfigCheck) -> ConfigCheck:
    """For settings that apply to a whole config file rather than to one server."""
    _tag(fn)
    CONFIG_CHECKS.append(fn)
    return fn


def redact(value: str, keep: int = 4) -> str:
    """Show only enough of a secret to recognise it, never enough to use it."""
    value = value.strip()
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}...{'*' * 4} ({len(value)} chars)"


def load_all() -> None:
    # Importing the modules registers their rules and checks.
    from . import changes, execution, poisoning, secrets, supply_chain, transport, trust  # noqa: F401
