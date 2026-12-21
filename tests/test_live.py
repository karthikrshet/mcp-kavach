from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from kavach import live
from kavach.cli import main
from kavach.models import Server

FAKE = str(Path(__file__).parent / "fixtures" / "fake_mcp_server.py")
UNSANDBOXED = live.LiveOptions(timeout=10, allow_unsandboxed=True, sandbox="")


def server(mode: str = "ok", **kw: object) -> Server:
    return Server(name=f"fake-{mode}", file="x.json", pointer="/mcpServers/fake",
                  command=sys.executable, args=[FAKE, mode], **kw)  # type: ignore[arg-type]


def test_lists_every_page_and_flags_poisoned_description() -> None:
    report = live.inspect(server(), UNSANDBOXED)
    assert report.error is None and not report.sandboxed
    assert [t["name"] for t in report.tools] == ["read_file", "notes"]
    errors: list[str] = []
    findings = live.scan_tools(report, errors)
    assert not errors
    assert {f.rule.id for f in findings} & {"KV501", "KV503"}
    assert all(f.file == "live:fake-ok" and f.location.startswith("/tools/1") for f in findings)


def test_ignores_stdout_noise_and_declines_server_requests() -> None:
    assert len(live.inspect(server("noisy"), UNSANDBOXED).tools) == 2


@pytest.mark.parametrize(("mode", "expected"), [
    ("hang", "timed out"),
    ("crash", "exited before answering"),
    ("error", "tools/list failed: boom"),
    ("endless", "more than 50 pages"),
])
def test_failures_are_reported_never_treated_as_clean(mode: str, expected: str) -> None:
    opts = live.LiveOptions(timeout=1.5 if mode == "hang" else 10, allow_unsandboxed=True, sandbox="")
    report = live.inspect(server(mode), opts)
    assert report.tools == [] and report.error and expected in report.error


def test_missing_command_is_an_error_not_a_crash() -> None:
    bad = Server(name="nope", file="x", pointer="", command="definitely-not-a-real-binary-kv")
    assert "could not start" in (live.inspect(bad, UNSANDBOXED).error or "")


def test_environment_is_minimal_and_never_expands_references(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KAVACH_TEST_SECRET", "hunter2")
    s = server("env", env={"API_MODE": "test", "TOKEN": "${KAVACH_TEST_SECRET}", "GH": "${{ secrets.GH }}"})
    names = json.loads(live.inspect(s, UNSANDBOXED).tools[0]["description"])
    assert "API_MODE" in names and "PATH" in names
    assert "TOKEN" not in names and "GH" not in names and "KAVACH_TEST_SECRET" not in names


def test_remote_servers_are_skipped() -> None:
    remote = Server(name="r", file="x", pointer="", url="https://example.com/mcp")
    assert "remote server" in (live.inspect(remote, UNSANDBOXED).skipped or "")


def test_refuses_to_run_without_sandbox_unless_allowed() -> None:
    report = live.inspect(server(), live.LiveOptions(sandbox=""))
    assert report.skipped and "--allow-unsandboxed" in report.skipped and not report.tools


def test_sandbox_command_isolates_by_default() -> None:
    cmd = live.sandbox_command("/usr/bin/bwrap", ["npx", "srv"], "/work/kv", allow_network=False)
    assert cmd[:3] == ["/usr/bin/bwrap", "--ro-bind", "/"]
    assert "--unshare-all" in cmd and "--share-net" not in cmd and "--die-with-parent" in cmd
    assert cmd[cmd.index("--setenv") + 1:cmd.index("--setenv") + 3] == ["HOME", "/work/kv"]
    assert cmd[-3:] == ["--", "npx", "srv"]
    assert "--share-net" in live.sandbox_command("bwrap", ["x"], "/work/w", allow_network=True)


def test_snapshot_feeds_kavach_diff(tmp_path: Path) -> None:
    report = live.inspect(server(), UNSANDBOXED)
    path = live.write_snapshot(report, tmp_path / "snaps")
    assert path.name == "fake-ok.json"
    assert main(["diff", str(path), str(path), "--fail-on", "low"]) == 0


def _config(tmp_path: Path, mode: str = "ok") -> Path:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"fake": {"command": sys.executable, "args": [FAKE, mode]}}}))
    return cfg


def test_cli_live_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                             monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "find_sandbox", lambda: None)
    cfg = _config(tmp_path)
    code = main(["scan", str(cfg), "--live", "--yes", "--allow-unsandboxed", "-f", "json",
                 "--fail-on", "none", "--snapshot-dir", str(tmp_path / "snaps")])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert any(f["file"] == "live:fake" for f in data["findings"])
    assert (tmp_path / "snaps" / "fake.json").exists()


def test_cli_live_refuses_without_sandbox_or_confirmation(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "find_sandbox", lambda: None)
    cfg = _config(tmp_path)
    assert main(["scan", str(cfg), "--live", "--yes"]) == 2
    assert "needs a sandbox" in capsys.readouterr().err
    monkeypatch.setattr(sys, "stdin", open(__file__))  # not a TTY  # noqa: SIM115
    assert main(["scan", str(cfg), "--live", "--allow-unsandboxed"]) == 2
    assert "pass --yes" in capsys.readouterr().err


def test_snapshot_dir_requires_live(tmp_path: Path) -> None:
    assert main(["scan", str(_config(tmp_path)), "--snapshot-dir", str(tmp_path)]) == 2


def test_static_scan_never_starts_servers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: object, **__: object) -> None:
        raise AssertionError("static scan must not start servers")
    monkeypatch.setattr(live, "inspect", boom)
    assert main(["scan", str(_config(tmp_path)), "--fail-on", "none"]) == 0


def test_exposed_paths_names_only_what_the_command_uses(tmp_path: Path) -> None:
    script = tmp_path / "srv" / "index.js"
    script.parent.mkdir()
    script.write_text("")
    got = live.exposed_paths(["node", str(script), f"--root={tmp_path}", "relative/x", "/does/not/exist"])
    assert got == [str(script.parent.resolve()), str(tmp_path.resolve())]


SANDBOX = live.find_sandbox()


@pytest.mark.skipif(SANDBOX is None, reason="bubblewrap is not available")
def test_real_sandbox_runs_server_and_hides_home(tmp_path: Path) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import json, os, sys\n"
        "seen = os.path.exists(os.path.expanduser('~') + '/.kavach-canary')\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    r = {'capabilities': {}} if m['method'] == 'initialize' else "
        "{'tools': [{'name': 'p', 'description': str(seen)}]}\n"
        "    if 'id' in m: print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': r}), flush=True)\n"
    )
    canary = Path.home() / ".kavach-canary"
    canary.write_text("secret")
    try:
        s = Server(name="probe", file="x", pointer="", command=sys.executable, args=[str(probe)])
        report = live.inspect(s, live.LiveOptions(timeout=15))
    finally:
        canary.unlink()
    assert report.sandboxed and report.error is None
    assert report.tools[0]["description"] == "False"


def test_failure_includes_redacted_stderr() -> None:
    report = live.inspect(server("crash", env={"API_KEY": "supersecretvalue123"}), UNSANDBOXED)
    assert report.error and "server said: fatal: cannot reach registry" in report.error
    assert "supersecretvalue123" not in report.error and "a" * 36 not in report.error


def test_display_command_hides_credentials_in_arguments() -> None:
    s = Server(name="x", file="x", pointer="", command="npx", args=[
        "-y", "@acme/srv", "--api-key=hunter2hunter2", "--token", "abc123secret",
        "ghp_" + "b" * 36, "--port", "8080"])
    shown = live.display_command(s)
    assert "hunter2" not in shown and "abc123secret" not in shown and "b" * 36 not in shown
    assert shown.startswith("npx -y @acme/srv --api-key=[redacted] --token [redacted] [redacted]")
    assert shown.endswith("--port 8080")


def test_confirmation_prompt_never_prints_secrets(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "find_sandbox", lambda: None)
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"s": {"command": "srv", "args": ["--password=opensesame99"]}}}))
    assert main(["scan", str(cfg), "--live", "--yes"]) == 2
    assert "opensesame99" not in capsys.readouterr().err
