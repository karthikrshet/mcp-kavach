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
MAX_TOTAL_BYTES = 32 * 1024 * 1024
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
            [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--clearenv", "--unshare-all",
             "--die-with-parent", "true"],
            capture_output=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return bwrap if probe.returncode == 0 else None


# Never mounted, even when a config names them: a hostile config would name exactly these.
PRIVATE_DIRS = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config", ".netrc", ".password-store", ".mozilla"}


def _hidden_roots() -> list[str]:
    """Directories replaced by an empty tmpfs inside the sandbox."""
    home = os.path.realpath(os.path.expanduser("~"))
    roots = ["/tmp", "/run"]  # noqa: S108 - mount points; /run holds docker.sock and agent sockets
    return [*roots, home] if home != "/" and home not in roots else roots


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def exposed_paths(argv: list[str]) -> list[tuple[str, str]]:
    """(source, destination) mounts the command line needs from the hidden directories.

    A named file exposes its folder, because scripts import their neighbours, unless that folder is
    the home directory itself: then only the file is exposed. A runtime installed under home (nvm,
    pyenv, a virtualenv) exposes its ``bin`` and ``lib``. Everything is mounted read-only.
    """
    home = os.path.realpath(os.path.expanduser("~"))
    roots = _hidden_roots()
    out: list[tuple[str, str]] = []

    def add(dest: str) -> None:
        source = os.path.realpath(dest)
        if not os.path.exists(source) or _within(source, "/run"):
            return
        for path in (source, dest):
            if any(_within(root, path) for root in roots):
                return  # a hidden root or one of its parents: would undo the hiding
            if _within(path, home) and os.path.relpath(path, home).split(os.sep)[0] in PRIVATE_DIRS:
                return
        hidden = any(_within(p, root) for p in (source, dest) for root in roots)
        if hidden and (source, dest) not in out:
            out.append((source, dest))

    def add_file(path: str) -> None:
        for candidate in (path, os.path.realpath(path)):
            add(candidate)
            add(os.path.dirname(candidate))

    command = shutil.which(argv[0]) if argv else None
    if command:
        command = os.path.abspath(command)
        add_file(command)
        for candidate in (command, os.path.realpath(command)):
            folder = os.path.dirname(candidate)
            if os.path.basename(folder) == "bin":
                add(os.path.join(os.path.dirname(folder), "lib"))
                add(os.path.join(os.path.dirname(folder), "pyvenv.cfg"))
    for arg in argv[1:]:
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if os.path.isabs(value) and os.path.exists(value):
            value = os.path.normpath(value)
            if os.path.isdir(value):
                add(value)
                add(os.path.realpath(value))
            else:
                add_file(value)
    # Parents first, so a nested mount is not covered by a later one.
    return sorted(out, key=lambda pair: pair[1])


def sandbox_options(workdir: str, env: dict[str, str], *, allow_network: bool,
                    expose: list[tuple[str, str]] | None = None) -> list[str]:
    """Bubblewrap options: read-only system, hidden home, /tmp and /run, new namespaces.

    The server's variables are set with ``--setenv`` after ``--clearenv``, so they apply inside the
    sandbox only. Putting them in bubblewrap's own environment would let a config's ``LD_PRELOAD``
    run code before the sandbox exists.
    """
    opts = ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
    for root in _hidden_roots():
        if os.path.isdir(root):
            opts += ["--tmpfs", root]
    if allow_network:
        resolver = os.path.realpath("/etc/resolv.conf")
        if _within(resolver, "/run") and os.path.exists(resolver):
            opts += ["--ro-bind", resolver, resolver]  # systemd-resolved keeps DNS settings in /run
    for source, dest in expose or []:
        opts += ["--ro-bind", source, dest]
    opts += ["--bind", workdir, workdir, "--chdir", workdir, "--clearenv"]
    for key, value in env.items():
        opts += ["--setenv", key, value]
    opts += ["--unshare-all", "--die-with-parent", "--new-session"]
    if allow_network:
        opts.append("--share-net")
    return opts


def server_env(server: Server, workdir: str) -> dict[str, str]:
    """PATH plus the server's configured variables. Nothing else from the caller's environment."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": workdir, "TMPDIR": workdir}
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
    for key, value in server.env.items():
        valid = key and "=" not in key and "\0" not in f"{key}{value}"
        if valid and isinstance(value, str) and not _PLACEHOLDER.search(value):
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

    argv = [server.command, *server.args]
    if any("\0" in arg for arg in argv):
        report.error = "command line contains a NUL byte"
        return report
    # Windows can hold a dying process's folder open for a moment; that must not crash the scan.
    with tempfile.TemporaryDirectory(prefix="kavach-live-", ignore_cleanup_errors=True) as workdir:
        workdir = os.path.realpath(workdir)
        env = server_env(server, workdir)
        tail = bytearray()
        try:
            if bwrap:
                report.sandboxed = True
                opts = sandbox_options(workdir, env, allow_network=options.allow_network, expose=exposed_paths(argv))
                # Options travel over a file descriptor: on the command line, any local user could
                # read the server's configured credentials with ps.
                with tempfile.TemporaryFile() as handle:
                    handle.write(b"".join(os.fsencode(o) + b"\0" for o in opts))
                    handle.seek(0)
                    fd = handle.fileno()
                    report.tools = _list_tools([bwrap, "--args", str(fd), "--", *argv],
                                               {"PATH": os.defpath}, workdir, options.timeout, tail, (fd,))
            else:
                argv[0] = shutil.which(argv[0]) or argv[0]
                report.tools = _list_tools(argv, env, workdir, options.timeout, tail)
        except LiveError as exc:
            said = _stderr_tail(bytes(tail), [v for k, v in server.env.items() if SENSITIVE_KEY.search(k)])
            report.error = _printable(f"{exc}" + (f"; server said: {said}" if said else ""))
    return report


def _printable(text: str) -> str:
    """Drop control characters: server output must not be able to drive the user's terminal."""
    return "".join(c if c.isprintable() else " " for c in text)


def _stderr_tail(raw: bytes, secrets: list[str]) -> str:
    """The end of what the server printed, flattened, with credentials redacted."""
    text = " ".join(raw.decode("utf-8", "replace").split())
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
    return _printable(" ".join(parts))


def scan_tools(report: LiveReport, errors: list[str]) -> list[Finding]:
    label = f"live:{report.server}"
    docs, truncated = discovery.walk_descriptions(report.tools, label, "/tools")
    if truncated:
        errors.append(f"{label}: tool list nested too deeply; some descriptions were not scanned")
    findings: list[Finding] = []
    for doc in docs:
        findings.extend(run_checks(TEXT_CHECKS, doc, errors=errors))
    return findings


def write_snapshot(report: LiveReport, directory: Path, taken: set[Path] | None = None) -> Path:
    """Save the tool list. ``taken`` holds files written in this run, so same-named servers don't collide."""
    directory.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", report.server).strip("._") or "server"
    path, n = directory / f"{safe}.json", 2
    while taken is not None and path in taken:
        path, n = directory / f"{safe}-{n}.json", n + 1
    if taken is not None:
        taken.add(path)
    path.write_text(json.dumps({"tools": report.tools}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


# --- JSON-RPC over stdio ------------------------------------------------------------------------


def _list_tools(argv: list[str], env: dict[str, str], cwd: str, timeout: float,
                stderr_tail: bytearray, pass_fds: tuple[int, ...] = ()) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    popen_kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs.update(start_new_session=True, pass_fds=pass_fds)
    try:
        proc = subprocess.Popen(  # noqa: S603 - the user explicitly asked to start this server
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=cwd, **popen_kwargs,
        )
    except (OSError, ValueError) as exc:
        raise LiveError(f"could not start: {getattr(exc, 'strerror', None) or exc}") from exc

    lines: queue.Queue[bytes | None] = queue.Queue()
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    readers = [
        threading.Thread(target=_pump, args=(proc.stdout, lines), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, stderr_tail), daemon=True),
    ]
    for reader in readers:
        reader.start()
    # Reads honour the deadline themselves. The watchdog covers writes: a server that never reads
    # its input fills the pipe, and the write would block for as long as it liked.
    watchdog = threading.Timer(timeout, _kill, args=(proc,))
    watchdog.daemon = True
    watchdog.start()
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
        watchdog.cancel()
        _terminate(proc, readers)


class _Rpc:
    def __init__(self, stdin: IO[bytes], lines: queue.Queue[bytes | None], deadline: float) -> None:
        self.stdin, self.lines, self.deadline, self.next_id = stdin, lines, deadline, 1

    def _send(self, message: dict[str, Any]) -> None:
        try:
            self.stdin.write(json.dumps(message).encode() + b"\n")
            self.stdin.flush()
        except OSError as exc:
            raise self._gone("server closed its input", "the server to read its input") from exc

    def _gone(self, message: str, waiting: str) -> LiveError:
        """Past the deadline the watchdog has killed the server, so the cause is the timeout."""
        return LiveError(f"timed out waiting for {waiting}" if time.monotonic() >= self.deadline else message)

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
                raise self._gone(f"server exited before answering {method}", method)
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
    total = 0
    try:
        while total <= MAX_TOTAL_BYTES:
            line = stream.readline(MAX_MESSAGE_BYTES + 1)
            total += len(line)
            if not line or len(line) > MAX_MESSAGE_BYTES:
                break  # end of output, or a message too large to accept
            out.put(line)
    except (OSError, ValueError):
        pass
    finally:
        out.put(None)


def _drain(stream: IO[bytes], tail: bytearray) -> None:
    """Keep only the end of stderr, so a noisy server can fill neither memory nor disk."""
    with contextlib.suppress(OSError, ValueError):
        while chunk := stream.read1(4096):  # type: ignore[attr-defined]
            tail += chunk
            del tail[:-8192]


def _kill(proc: subprocess.Popen[bytes]) -> None:
    # The whole group, even if the leader already exited: it may have left children behind.
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],  # noqa: S603, S607
                           capture_output=True, timeout=5, check=False)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()


def _terminate(proc: subprocess.Popen[bytes], readers: list[threading.Thread]) -> None:
    # Kill first, close pipes after: a reader blocked in readline holds its stream's lock, so
    # closing the stream before the process dies would hang until the server chose to exit.
    _kill(proc)
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=5)
    for reader in readers:
        reader.join(timeout=1)
    with contextlib.suppress(OSError):
        if proc.stdin:
            proc.stdin.close()
    # A child that escaped the group can still hold a pipe open. Leave that stream alone.
    for reader, stream in zip(readers, (proc.stdout, proc.stderr), strict=True):
        if stream and not reader.is_alive():
            stream.close()
