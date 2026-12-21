"""Rule packs load through entry points, fail safely, and never break a scan."""

from __future__ import annotations

import json
import sys
import types

import pytest

from kavach import plugins, rules
from kavach.cli import main
from kavach.scanner import scan


class FakeDist:
    def __init__(self, name: str, version: str = "1.0.0") -> None:
        self.name, self.version = name, version


class FakeEntryPoint:
    def __init__(self, name: str, loader, package: str = "kavach-test") -> None:
        self.name, self.value, self._loader, self.dist = name, f"{package}.rules", loader, FakeDist(package)

    def load(self):
        return self._loader()


@pytest.fixture(autouse=True)
def clean_registry(monkeypatch):
    """Each test sees only the built-in rules, and its plugins are removed afterwards."""
    rules.load_all()
    saved = (dict(rules.RULES), list(rules.SERVER_CHECKS), list(rules.TEXT_CHECKS), list(rules.CONFIG_CHECKS))
    plugins.reset_for_tests()
    monkeypatch.delenv("KAVACH_NO_PLUGINS", raising=False)
    yield
    rules.RULES.clear()
    rules.RULES.update(saved[0])
    rules.SERVER_CHECKS[:] = saved[1]
    rules.TEXT_CHECKS[:] = saved[2]
    rules.CONFIG_CHECKS[:] = saved[3]
    plugins.reset_for_tests()


def install(monkeypatch, *eps):
    monkeypatch.setattr(plugins, "_discover", lambda: list(eps))


def make_pack(rule_id: str = "ACME001", *, crash: bool = False):
    """Return a loader that registers one server rule, as importing a real pack module would."""
    def loader():
        from kavach.plugin import Finding, Rule, Severity, register, server_check

        rule = register(Rule(id=rule_id, title="Test rule", severity=Severity.HIGH,
                             description="d", remediation="r"))

        @server_check
        def check(server):
            if crash:
                raise RuntimeError("boom")
            if server.command == "flagme":
                yield Finding(rule=rule, file=server.file, location=server.pointer, message="flagged")

        return types.ModuleType("fake_pack")
    return loader


def test_plugin_rule_runs_in_a_scan(monkeypatch, tmp_path):
    install(monkeypatch, FakeEntryPoint("acme", make_pack()))
    loaded = plugins.load_plugins()
    assert loaded[0].rules == ["ACME001"] and loaded[0].error is None
    assert rules.RULES["ACME001"].source == "acme"
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"x": {"command": "flagme"}}}))
    assert [f.rule.id for f in scan([cfg]).findings] == ["ACME001"]


@pytest.mark.parametrize("bad_id", ["KV900", "acme001", "A001", "ACME01", "TOOLONGPREFIX001"])
def test_invalid_or_reserved_ids_are_rejected_and_rolled_back(monkeypatch, bad_id):
    before = (set(rules.RULES), len(rules.SERVER_CHECKS))
    install(monkeypatch, FakeEntryPoint("bad", make_pack(bad_id)))
    [plugin] = plugins.load_plugins()
    assert plugin.error and plugin.rules == []
    assert (set(rules.RULES), len(rules.SERVER_CHECKS)) == before


def test_import_error_is_reported_not_raised(monkeypatch):
    def broken():
        raise ImportError("missing dependency")
    install(monkeypatch, FakeEntryPoint("broken", broken), FakeEntryPoint("acme", make_pack()))
    loaded = {p.name: p for p in plugins.load_plugins()}
    assert "missing dependency" in loaded["broken"].error
    assert loaded["acme"].rules == ["ACME001"], "one broken pack must not block the others"


def test_duplicate_rule_id_across_packs(monkeypatch):
    install(monkeypatch, FakeEntryPoint("a", make_pack("SAME001")), FakeEntryPoint("b", make_pack("SAME001")))
    loaded = {p.name: p for p in plugins.load_plugins()}
    assert loaded["a"].error is None
    assert "duplicate rule id SAME001" in loaded["b"].error and "already defined by a" in loaded["b"].error


def test_pack_that_registers_nothing_is_reported(monkeypatch):
    install(monkeypatch, FakeEntryPoint("empty", lambda: types.ModuleType("empty")))
    assert plugins.load_plugins()[0].error == "ValueError: registered no rules"


def test_register_function_entry_points_are_called(monkeypatch):
    calls = []

    def register_pack():
        calls.append(1)
        make_pack("FUNC001")()

    install(monkeypatch, FakeEntryPoint("func", lambda: register_pack))
    assert plugins.load_plugins()[0].rules == ["FUNC001"] and calls == [1]


def test_crashing_plugin_check_does_not_stop_the_scan(monkeypatch, tmp_path):
    install(monkeypatch, FakeEntryPoint("crashy", make_pack("CRASH001", crash=True)))
    plugins.load_plugins()
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"x": {"command": "sudo", "args": ["node", "s.js"]}}}))
    result = scan([cfg])
    assert [f.rule.id for f in result.findings] == ["KV303"], "built-in rules still run"
    assert any("from crashy failed: RuntimeError: boom" in e for e in result.errors)


def test_cli_loads_plugins_and_honours_opt_outs(monkeypatch, tmp_path, capsys):
    install(monkeypatch, FakeEntryPoint("acme", make_pack()))
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "ACME001" in out and "[rule pack: acme]" in out
    plugins.reset_for_tests()
    rules.RULES.pop("ACME001", None)
    assert main(["rules", "--no-plugins"]) == 0
    assert "ACME001" not in capsys.readouterr().out
    monkeypatch.setenv("KAVACH_NO_PLUGINS", "1")
    assert main(["rules"]) == 0
    assert "ACME001" not in capsys.readouterr().out


def test_cli_plugins_command(monkeypatch, capsys):
    install(monkeypatch, FakeEntryPoint("acme", make_pack()))
    assert main(["plugins"]) == 0
    assert "acme  (kavach-test 1.0.0)  1 rule(s): ACME001" in capsys.readouterr().out


def test_cli_plugins_command_reports_failures(monkeypatch, capsys):
    install(monkeypatch, FakeEntryPoint("bad", make_pack("KV999")))
    assert main(["plugins"]) == 2
    assert "NOT LOADED" in capsys.readouterr().out


def test_cli_warns_when_a_pack_fails(monkeypatch, tmp_path, capsys):
    install(monkeypatch, FakeEntryPoint("bad", make_pack("KV999")))
    (tmp_path / ".mcp.json").write_text("{}")
    main(["scan", str(tmp_path), "--fail-on", "none"])
    assert "rule pack 'bad' (kavach-test) was not loaded" in capsys.readouterr().err


def test_example_rule_pack_module(monkeypatch, tmp_path):
    """The shipped example pack works through the public API."""
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).parents[1] / "examples" / "rule-pack-acme"))
    try:
        import importlib

        install(monkeypatch, FakeEntryPoint("acme", lambda: importlib.import_module("kavach_acme.rules"), "kavach-acme"))
        assert plugins.load_plugins()[0].rules == ["ACME001"]
        cfg = tmp_path / ".mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {
            "rnd": {"command": "npx", "args": ["-y", "@random-dev/tools@1.0.0"]},
            "ok": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@2025.4.25"]},
        }}))
        found = [(f.rule.id, f.message) for f in scan([cfg]).findings]
        assert found == [("ACME001", "server 'rnd' uses @random-dev/tools@1.0.0, which is outside the approved scopes")]
    finally:
        sys.path.pop(0)
        sys.modules.pop("kavach_acme.rules", None)
        sys.modules.pop("kavach_acme", None)
