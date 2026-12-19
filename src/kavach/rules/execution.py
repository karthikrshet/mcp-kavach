"""KV301-KV304: how much of the host a server can reach once it is running."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..models import Finding, Rule, Server, Severity
from . import register, server_check

KV301 = register(Rule(
    id="KV301",
    title="Server launched through a shell",
    severity=Severity.HIGH,
    description=(
        "The server command is a shell with an inline script (sh -c, bash -c, cmd /c, "
        "powershell -Command). The real command is hidden from review tools, and a remote "
        "script piped into a shell (curl ... | sh) runs whatever the remote host returns."
    ),
    remediation="Call the server binary directly with an explicit argument list, and never pipe downloads into a shell.",
))

KV302 = register(Rule(
    id="KV302",
    title="Container escapes its sandbox",
    severity=Severity.HIGH,
    description=(
        "The container runs privileged, shares the host network or PID namespace, adds "
        "broad capabilities, or mounts the host root or Docker socket. Any of these lets a "
        "compromised server take over the host."
    ),
    remediation="Drop the flag. Mount only the directories the server needs, read-only where possible.",
))

KV303 = register(Rule(
    id="KV303",
    title="Server runs with elevated privileges",
    severity=Severity.HIGH,
    description="The server is started through sudo, doas or runas, so every tool call runs as an administrator.",
    remediation="Run the server as your normal user and grant narrowly scoped permissions instead.",
))

KV401 = register(Rule(
    id="KV401",
    title="Overly broad filesystem access",
    severity=Severity.MEDIUM,
    description=(
        "A server is given the filesystem root or your whole home directory. A single "
        "prompt injection in any document the agent reads can then reach every file you own."
    ),
    remediation="Allow only the project directories the agent needs.",
))

KV402 = register(Rule(
    id="KV402",
    title="Credential directory exposed to a server",
    severity=Severity.HIGH,
    description="A server is pointed at a directory that holds credentials (.ssh, .aws, .gnupg, .kube, .docker).",
    remediation="Remove the path. If the server truly needs a credential, pass a scoped token through the environment.",
))

SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e"}
PIPE_TO_SHELL = re.compile(r"(curl|wget|iwr|invoke-webrequest)[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|iex|python3?)\b", re.I)
ELEVATE = {"sudo", "doas", "runas", "gsudo"}

BROAD_PATHS = {"", "~", "$home", "${home}", "%userprofile%", "c:", "/users", "/home"}  # compared lowercased, without trailing separators
CRED_DIR = re.compile(r"(^|[\\/:])\.(ssh|aws|gnupg|kube|docker|azure|config[\\/]gcloud)([\\/]|$)", re.I)


def _exe(token: str) -> str:
    return re.split(r"[\\/]", token)[-1].lower().removesuffix(".exe")


@server_check
def check_execution(server: Server) -> Iterator[Finding]:
    argv = server.argv
    if not argv:
        return
    exe = _exe(argv[0])

    if exe in ELEVATE:
        yield Finding(
            rule=KV303, file=server.file, location=f"{server.pointer}/command",
            message=f"server '{server.name}' starts via {exe}", evidence=" ".join(argv)[:160],
        )
        argv = argv[1:]
        exe = _exe(argv[0]) if argv else ""

    if exe in SHELLS and any(a.lower() in SHELL_FLAGS for a in argv[1:]):
        script = " ".join(argv[1:])
        piped = bool(PIPE_TO_SHELL.search(script))
        yield Finding(
            rule=KV301, file=server.file, location=f"{server.pointer}/args",
            severity=Severity.CRITICAL if piped else None,
            message=(
                f"server '{server.name}' downloads a script and pipes it into a shell" if piped
                else f"server '{server.name}' is wrapped in an inline {exe} script"
            ),
            evidence=script[:160],
        )

    if exe in {"docker", "podman"}:
        yield from _check_container(server, argv)

    yield from _check_paths(server)


def _check_container(server: Server, argv: list[str]) -> Iterator[Finding]:
    joined = " ".join(argv)
    problems: list[str] = []
    if "--privileged" in argv:
        problems.append("--privileged")
    for flag in ("--network", "--net", "--pid", "--ipc", "--uts", "--userns"):
        if re.search(rf"{flag}[= ]host\b", joined):
            problems.append(f"{flag}=host")
    if re.search(r"--cap-add[= ](ALL|SYS_ADMIN|SYS_PTRACE|NET_ADMIN|SYS_MODULE)\b", joined, re.I):
        problems.append("--cap-add with a dangerous capability")
    if "docker.sock" in joined:
        problems.append("Docker socket mounted")
    if re.search(r"(?:-v|--volume)[= ]/:|source=/(?:,|\s|$)", joined):
        problems.append("host root mounted")
    for p in problems:
        yield Finding(
            rule=KV302, file=server.file, location=f"{server.pointer}/args",
            message=f"container for server '{server.name}': {p}", evidence=joined[:160],
        )


def _check_paths(server: Server) -> Iterator[Finding]:
    for i, arg in enumerate(server.args):
        values = [arg]
        if "=" in arg or ":" in arg and arg.startswith(("-v", "--volume", "type=bind")):
            values += re.split(r"[=:,]", arg)
        for value in values:
            v = value.strip().strip("\"'")
            if not v:
                continue
            if CRED_DIR.search(v):
                yield Finding(
                    rule=KV402, file=server.file, location=f"{server.pointer}/args/{i}",
                    message=f"server '{server.name}' can read credential directory '{v}'", evidence=v,
                )
                break
            if v.lower().rstrip("/\\") in BROAD_PATHS or re.fullmatch(r"(/home/[^/]+|/Users/[^/]+|[A-Za-z]:\\Users\\[^\\]+)/?\\?", v):
                yield Finding(
                    rule=KV401, file=server.file, location=f"{server.pointer}/args/{i}",
                    message=f"server '{server.name}' is granted '{v}'", evidence=v,
                )
                break
