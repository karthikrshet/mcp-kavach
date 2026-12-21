"""Rule packs: third-party rules that installed packages add through an entry point.

A rule pack is an ordinary Python package that declares, in its pyproject.toml::

    [project.entry-points."kavach.rules"]
    acme = "kavach_acme.rules"

Importing that module registers its rules with the same decorators the built-in rules use
(see :mod:`kavach.plugin`). Plugins are code you chose to install: kavach loads only packages
installed in its own environment, never files from a scanned repository, and ``--no-plugins``
(or ``KAVACH_NO_PLUGINS=1``) turns them all off.

Loading is transactional. If a plugin fails to import, or registers an invalid or duplicate rule,
everything it registered is removed again, the failure is reported, and the scan goes on.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from importlib.metadata import EntryPoint, entry_points
from types import ModuleType

from . import rules

GROUP = "kavach.rules"


@dataclass
class LoadedPlugin:
    name: str
    package: str
    version: str
    rules: list[str] = field(default_factory=list)
    error: str | None = None


_loaded: list[LoadedPlugin] | None = None


def disabled_by_env() -> bool:
    return os.environ.get("KAVACH_NO_PLUGINS", "").strip().lower() in {"1", "true", "yes"}


def _discover() -> list[EntryPoint]:
    return sorted(entry_points(group=GROUP), key=lambda ep: ep.name)


def load_plugins() -> list[LoadedPlugin]:
    """Load every installed rule pack once and report what each one added or why it failed."""
    global _loaded
    if _loaded is not None:
        return _loaded
    rules.load_all()
    _loaded = [_load_one(ep) for ep in _discover()]
    return _loaded


def _load_one(ep: EntryPoint) -> LoadedPlugin:
    dist = getattr(ep, "dist", None)
    plugin = LoadedPlugin(
        name=ep.name,
        package=getattr(dist, "name", None) or ep.value.split(":")[0].split(".")[0],
        version=getattr(dist, "version", None) or "unknown",
    )
    before_rules = set(rules.RULES)
    before = (len(rules.SERVER_CHECKS), len(rules.TEXT_CHECKS), len(rules.CONFIG_CHECKS))
    rules._current_source = ep.name
    try:
        obj = ep.load()
        if callable(obj) and not isinstance(obj, (ModuleType, type)):
            obj()  # an entry point may also name a register() function instead of a module
        plugin.rules = sorted(set(rules.RULES) - before_rules)
        if not plugin.rules:
            raise ValueError("registered no rules")
    except Exception as exc:  # noqa: BLE001 - a broken plugin is reported, never fatal
        for rule_id in set(rules.RULES) - before_rules:
            del rules.RULES[rule_id]
        del rules.SERVER_CHECKS[before[0]:]
        del rules.TEXT_CHECKS[before[1]:]
        del rules.CONFIG_CHECKS[before[2]:]
        plugin.rules = []
        plugin.error = f"{type(exc).__name__}: {exc}"
    finally:
        rules._current_source = None
    return plugin


def reset_for_tests() -> None:
    """Forget loaded plugins so a test can load a different set. Not for normal use."""
    global _loaded
    _loaded = None
