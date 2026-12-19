"""Rule registry.

Every rule is a pure function that receives a normalised input (a ``Server`` or a
``TextDocument``) and yields ``Finding`` objects. Rules never touch the network,
never execute anything they inspect, and never print secrets: evidence passes
through :func:`redact` first.
"""

from __future__ import annotations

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


def register(rule: Rule) -> Rule:
    if rule.id in RULES:
        raise ValueError(f"duplicate rule id {rule.id}")
    RULES[rule.id] = rule
    return rule


def server_check(fn: ServerCheck) -> ServerCheck:
    SERVER_CHECKS.append(fn)
    return fn


def text_check(fn: TextCheck) -> TextCheck:
    TEXT_CHECKS.append(fn)
    return fn


def config_check(fn: ConfigCheck) -> ConfigCheck:
    """For settings that apply to a whole config file rather than to one server."""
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
