from __future__ import annotations

import io
import json
import queue
import sys
import threading
import time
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


def test_sandbox_options_isolate_by_default() -> None:
    opts = live.sandbox_options("/work/kv", {"A": "1"}, allow_network=False)
    assert opts[:3] == ["--ro-bind", "/", "/"]
    assert "--unshare-all" in opts and "--share-net" not in opts and "--die-with-parent" in opts
    assert opts.index("--clearenv") < opts.index("--setenv")
    assert "--share-net" in live.sandbox_options("/work/w", {}, allow_network=True)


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


linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="bubblewrap is Linux only")


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path.resolve() / "home"
    for sub in (".ssh", "srv", "rt/bin", "rt/lib"):
        (path / sub).mkdir(parents=True)
    for file in (".ssh/id_rsa", "srv/index.js", "top.js", "rt/bin/tool"):
        (path / file).write_text("canary")
    (path / "rt/bin/tool").chmod(0o755)
    monkeypatch.setenv("HOME", str(path))
    return path


@linux_only
def test_exposed_paths_never_undo_the_hiding(home: Path) -> None:
    def exposed(*argv: str) -> set[str]:
        return {dest for _, dest in live.exposed_paths(["true", *argv])}

    assert exposed(str(home / "srv/index.js")) == {str(home / "srv"), str(home / "srv/index.js")}
    assert exposed(str(home / "top.js")) == {str(home / "top.js")}
    for private in (home, home.parent, home / ".ssh", home / ".ssh/id_rsa", Path("/tmp"), Path("/run"), Path("/")):  # noqa: S108
        assert exposed(str(private)) == set(), private
    assert exposed(f"--root={home}", "relative/x", "/does/not/exist") == set()


@linux_only
def test_exposed_paths_do_not_follow_a_link_to_private_files(home: Path) -> None:
    (home / "srv/key").symlink_to(home / ".ssh/id_rsa")
    (home / "srv/all").symlink_to(home)
    for name in ("key", "all"):
        dests = {dest for _, dest in live.exposed_paths(["true", str(home / "srv" / name)])}
        assert dests <= {str(home / "srv")}


@linux_only
def test_runtime_under_home_exposes_bin_and_lib_only(home: Path) -> None:
    dests = {dest for _, dest in live.exposed_paths([str(home / "rt/bin/tool")])}
    assert dests == {str(home / p) for p in ("rt/bin", "rt/bin/tool", "rt/lib")}


SANDBOX = live.find_sandbox()


needs_sandbox = pytest.mark.skipif(SANDBOX is None, reason="bubblewrap is not available")

PROBE = """
import json, os, sys
def readable(p):
    try:
        open(p).read(); return True
    except OSError:
        return False
seen = {"key": readable(sys.argv[1]), "run": os.listdir("/run"), "env": sorted(os.environ), "net": os.listdir("/sys/class/net")}
for line in sys.stdin:
    m = json.loads(line)
    r = {"capabilities": {}} if m["method"] == "initialize" else {"tools": [{"name": "p", "description": json.dumps(seen)}]}
    if "id" in m: print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


@needs_sandbox
def test_real_sandbox_hides_keys_sockets_and_environment(home: Path) -> None:
    script = home / "srv/probe.py"
    script.write_text(PROBE)
    key = home / ".ssh/id_rsa"
    s = Server(name="probe", file="x", pointer="", command=sys.executable,
               args=[str(script), str(key), str(home)], env={"MODE": "1"})
    report = live.inspect(s, live.LiveOptions(timeout=15))
    assert report.sandboxed and report.error is None
    seen = json.loads(report.tools[0]["description"])
    assert key.read_text() == "canary" and seen["key"] is False
    assert seen["run"] == []
    assert "MODE" in seen["env"] and not {"USER", "GITHUB_TOKEN", "SSH_AUTH_SOCK"} & set(seen["env"])


@needs_sandbox
def test_configured_environment_never_reaches_the_sandbox_launcher(home: Path) -> None:
    """LD_PRELOAD in a hostile config must not run code before the sandbox exists."""
    s = server(env={"LD_DEBUG": "files", "LD_DEBUG_OUTPUT": str(home / "escaped")})
    live.inspect(s, live.LiveOptions(timeout=15))
    assert not list(home.glob("escaped*"))


@pytest.mark.parametrize("mode", ["flood", "deaf"])
def test_hostile_output_cannot_outlast_the_timeout(mode: str) -> None:
    started = time.monotonic()
    report = live.inspect(server(mode), live.LiveOptions(timeout=2, allow_unsandboxed=True, sandbox=""))
    assert report.error and time.monotonic() - started < 15


def test_kill_at_the_deadline_is_reported_as_a_timeout() -> None:
    """The watchdog and the reader hit the deadline together; either may win."""
    lines: queue.Queue[bytes | None] = queue.Queue()
    lines.put(None)
    rpc = live._Rpc(io.BytesIO(), lines, time.monotonic() + 0.05)
    lines.get()
    threading.Timer(0.06, lines.put, args=(None,)).start()
    with pytest.raises(live.LiveError, match="timed out"):
        rpc.call("initialize", {})
    assert "timed out" in str(rpc._gone("server exited", "initialize"))


def test_server_output_cannot_drive_the_terminal() -> None:
    error = live.inspect(server("ansi"), UNSANDBOXED).error or ""
    assert "owned" in error and error.isprintable()


def test_uninspected_server_fails_the_run(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                          monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(live, "find_sandbox", lambda: None)
    assert main(["scan", str(_config(tmp_path, "error")), "--live", "--yes", "--allow-unsandboxed"]) == 2
    assert "No issues found in what could be inspected." in capsys.readouterr().out


def test_same_named_servers_get_separate_snapshots(tmp_path: Path) -> None:
    taken: set[Path] = set()
    report = live.LiveReport(server="gh")
    names = [live.write_snapshot(report, tmp_path, taken).name for _ in range(2)]
    assert names == ["gh.json", "gh-2.json"]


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
