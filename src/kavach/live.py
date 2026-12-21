"""Opt-in live inspection: start stdio MCP servers, list their tools, scan what they say.

Static scanning reads the config. A server can still describe its tools differently at runtime, and
those runtime descriptions are what the agent reads. Live mode asks each stdio server for its tool
list and runs the same text rules over it.

This is the only part of kavach that executes anything, so it is built defensively:

* Nothing runs unless the user passes ``--live`` and confirms (``--yes`` in scripts).
* On Linux the server runs inside bubblewrap: read-only root, empty ``/tmp`` and home, new
  namespaces, and no network unless ``--live-allow-network`` is given. Without a sandbox kavach
  refuses to start servers unless ``--allow-unsandboxed`` is passed.
* The environment holds ``PATH`` and the server's own configured variables, nothing from the user's
  shell. Unresolved ``${VAR}`` references are dropped, never expanded from the caller.
* Every server gets a hard timeout and a cap on message size and page count; the whole process
  group is killed afterwards.
* Remote (URL) servers are skipped: live mode never makes network connections itself.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from . import __version__, discovery
from .models import Finding, Server
from .rules import TEXT_CHECKS, run_checks
from .rules.secrets import PROVIDER_PATTERNS, SENSITIVE_KEY

PROTOCOL_VERSION = "2025-06-18"
MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_PAGES = 50
STDERR_TAIL = 600
REDACTED = "[redacted]"
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\$\{\{[^}]*\}\}")


class LiveError(Exception):
    """A server could not be inspected. The message is safe to show."""


@dataclass
class LiveOptions:
    timeout: float = 20.0
    allow_unsandboxed: bool = False
    allow_network: bool = False
    sandbox: str | None = None  # path to bwrap; None means auto-detect


@dataclass
class LiveReport:
    server: str
    tools: list[dict[str, Any]] = field(default_factory=list)
    sandboxed: bool = False
    error: str | None = None
    skipped: str | None = None


def find_sandbox() -> str | None:
    """Return the bubblewrap binary if it exists and can actually create a sandbox here."""
    if not sys.platform.startswith("linux"):
        return None
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None
    try:
        probe = subprocess.run(  # noqa: S603 - fixed argv, probes that the sandbox works
            [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-all", "--die-with-parent", "true"],
            capture_output=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bwrap if probe.returncode == 0 else None


def exposed_paths(argv: list[str]) -> list[str]:
    """Paths the server's own command line names, so a hidden home still lets ``node ~/srv/index.js`` run.

    A named file exposes its folder (scripts import their neighbours); a named folder exposes
    itself. Both are mounted read-only.
    """
    out: list[str] = []
    for arg in argv:
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if not os.path.isabs(value):
            continue
        path = os.path.realpath(value)
        target = path if os.path.isdir(path) else os.path.dirname(path) if os.path.exists(path) else None
        if target and target != "/" and target not in out:
            out.append(target)
    return out


def sandbox_command(bwrap: str, argv: list[str], workdir: str, *, allow_network: bool,
                    expose: list[str] | None = None) -> list[str]:
    """Wrap argv in bubblewrap: read-only system, private writable home and /tmp, new namespaces."""
    home = os.path.expanduser("~")
    # "/tmp" here is a mount point inside the sandbox, replaced by an empty tmpfs, not a temp file.
    cmd = [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]  # noqa: S108
    if home not in {"/", "/tmp", workdir}:  # noqa: S108
        cmd += ["--tmpfs", home]  # hide the user's dotfiles, keys and tokens
    for path in expose or []:
        cmd += ["--ro-bind", path, path]
    cmd += [
        "--bind", workdir, workdir,
        "--setenv", "HOME", workdir,
        "--chdir", workdir,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
    ]
    if allow_network:
        cmd.append("--share-net")
    return [*cmd, "--", *argv]


def server_env(server: Server, workdir: str) -> dict[str, str]:
    """PATH plus the server's configured variables. Nothing else from the caller's environment."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": workdir, "TMPDIR": workdir}
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
    for key, value in server.env.items():
        if isinstance(value, str) and not _PLACEHOLDER.search(value):
            env[key] = value
    return env


def inspect(server: Server, options: LiveOptions) -> LiveReport:
    report = LiveReport(server=server.name)
    if not server.command:
        report.skipped = "remote server; live mode only starts local stdio servers"
        return report

    bwrap = options.sandbox if options.sandbox is not None else find_sandbox()
    if not bwrap and not options.allow_unsandboxed:
        report.skipped = "no sandbox available (bubblewrap on Linux); pass --allow-unsandboxed to run it anyway"
        return report

    with tempfile.TemporaryDirectory(prefix="kavach-live-") as workdir:
        argv = [server.command, *server.args]
        if bwrap:
            argv = sandbox_command(bwrap, argv, workdir, allow_network=options.allow_network,
                                   expose=exposed_paths(argv))
            report.sandboxed = True
        else:
            resolved = shutil.which(server.command)
            if resolved:
                argv[0] = resolved
        env = server_env(server, workdir)
        with tempfile.TemporaryFile() as stderr:
            try:
                report.tools = _list_tools(argv, env, workdir, options.timeout, stderr)
            except LiveError as exc:
                tail = _stderr_tail(stderr, [v for k, v in server.env.items() if SENSITIVE_KEY.search(k)])
                report.error = f"{exc}" + (f"; server said: {tail}" if tail else "")
    return report


def _stderr_tail(stream: IO[bytes], secrets: list[str]) -> str:
    """The end of what the server printed, flattened, with credentials redacted."""
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(max(0, size - 8192))
    text = " ".join(stream.read().decode("utf-8", "replace").split())
    for value in sorted((v for v in secrets if isinstance(v, str) and len(v) >= 6), key=len, reverse=True):
        text = text.replace(value, REDACTED)
    for _, pattern in PROVIDER_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text[-STDERR_TAIL:]


def display_command(server: Server) -> str:
    """The server's command line for prompts and messages, with credential-looking arguments hidden."""
    parts = [server.command or ""]
    hide_next = False
    for arg in server.args:
        if hide_next:
            parts.append(REDACTED)
            hide_next = False
            continue
        flag, sep, _ = arg.partition("=")
        if sep and SENSITIVE_KEY.search(flag):
            parts.append(f"{flag}={REDACTED}")
        elif any(p.search(arg) for _, p in PROVIDER_PATTERNS):
            parts.append(REDACTED)
        else:
            parts.append(arg)
            hide_next = arg.startswith("-") and bool(SENSITIVE_KEY.search(arg))
    return " ".join(parts)


def scan_tools(report: LiveReport, errors: list[str]) -> list[Finding]:
    label = f"live:{report.server}"
    docs, truncated = discovery.walk_descriptions(report.tools, label, "/tools")
    if truncated:
        errors.append(f"{label}: tool list nested too deeply; some descriptions were not scanned")
    findings: list[Finding] = []
    for doc in docs:
        findings.extend(run_checks(TEXT_CHECKS, doc, errors=errors))
    return findings


def write_snapshot(report: LiveReport, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", report.server).strip("._") or "server"
    path = directory / f"{safe}.json"
    path.write_text(json.dumps({"tools": report.tools}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


# --- JSON-RPC over stdio ------------------------------------------------------------------------


def _list_tools(argv: list[str], env: dict[str, str], cwd: str, timeout: float,
                stderr: IO[bytes] | None = None) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    popen_kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    else:
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(  # noqa: S603 - the user explicitly asked to start this server
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=stderr if stderr is not None else subprocess.DEVNULL,
            env=env, cwd=cwd, **popen_kwargs,
        )
    except OSError as exc:
        raise LiveError(f"could not start: {exc.strerror or exc}") from exc

    lines: queue.Queue[bytes | None] = queue.Queue()
    assert proc.stdout is not None and proc.stdin is not None
    threading.Thread(target=_pump, args=(proc.stdout, lines), daemon=True).start()
    rpc = _Rpc(proc.stdin, lines, deadline)
    try:
        init = rpc.call("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-kavach", "version": __version__},
        })
        if not isinstance(init, dict) or not isinstance(init.get("capabilities"), dict):
            raise LiveError("server sent an invalid initialize result")
        rpc.notify("notifications/initialized")
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            page = rpc.call("tools/list", {"cursor": cursor} if cursor else {})
            if not isinstance(page, dict) or not isinstance(page.get("tools"), list):
                raise LiveError("server sent an invalid tools/list result")
            tools.extend(t for t in page["tools"] if isinstance(t, dict))
            nxt = page.get("nextCursor")
            if not isinstance(nxt, str) or not nxt:
                return tools
            cursor = nxt
        raise LiveError(f"tools/list returned more than {MAX_PAGES} pages")
    finally:
        _terminate(proc)


class _Rpc:
    def __init__(self, stdin: IO[bytes], lines: queue.Queue[bytes | None], deadline: float) -> None:
        self.stdin, self.lines, self.deadline, self.next_id = stdin, lines, deadline, 1

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self.stdin.write(json.dumps(message).encode() + b"\n")
            self.stdin.flush()
        except OSError as exc:
            raise LiveError("server closed its input") from exc

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def call(self, method: str, params: dict[str, Any]) -> Any:
        msg_id = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params})
        while True:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise LiveError(f"timed out waiting for {method}")
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty:
                raise LiveError(f"timed out waiting for {method}") from None
            if line is None:
                raise LiveError(f"server exited before answering {method}")
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # stray logging on stdout; the spec forbids it, servers do it anyway
            if not isinstance(msg, dict):
                continue
            if "method" in msg and "id" in msg:  # a request from the server: decline it
                self._send({"jsonrpc": "2.0", "id": msg["id"],
                            "error": {"code": -32601, "message": "not supported by mcp-kavach"}})
                continue
            if msg.get("id") != msg_id:
                continue
            if "error" in msg:
                err = msg["error"]
                text = err.get("message") if isinstance(err, dict) else None
                raise LiveError(f"{method} failed: {str(text)[:200] if text else 'unknown error'}")
            return msg.get("result")


def _pump(stream: IO[bytes], out: queue.Queue[bytes | None]) -> None:
    try:
        while True:
            line = stream.readline(MAX_MESSAGE_BYTES + 1)
            if not line:
                break
            if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
                break  # oversized message: stop reading; the caller times out or sees EOF
            out.put(line)
    except (OSError, ValueError):
        pass
    finally:
        out.put(None)


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    # Kill first, close pipes after: the reader thread holds stdout's lock while blocked in
    # readline, so closing it before the process dies would hang until the server chose to exit.
    if proc.poll() is None:
        try:
            if sys.platform == "win32":
                proc.kill()
            else:
                os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=5)
    for stream in (proc.stdin, proc.stdout):
        try:
            if stream:
                stream.close()
        except OSError:
            pass
