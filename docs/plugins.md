# Writing a rule pack

A rule pack adds your own rules to mcp-kavach: company policy, an internal registry, a new attack pattern you want to catch before it reaches the built-in set. Rules from packs run alongside the built-in ones and appear in every output format, including SARIF and the GitHub Action.

A working example lives in [examples/rule-pack-acme](../examples/rule-pack-acme). Copy it to start.

## 1. Declare the entry point

```toml
# pyproject.toml
[project]
name = "kavach-acme"
dependencies = ["mcp-kavach>=1.1"]

[project.entry-points."kavach.rules"]
acme = "kavach_acme.rules"
```

When kavach starts, it imports `kavach_acme.rules`. The entry point may also name a function (`"kavach_acme.rules:register"`), which kavach calls once.

## 2. Register rules and checks

```python
from kavach.plugin import Finding, Rule, Severity, register, server_check

ACME001 = register(Rule(
    id="ACME001",
    title="MCP server from an unapproved npm scope",
    severity=Severity.HIGH,
    description="Why this matters, in one or two sentences.",
    remediation="What the user should do today.",
    help_uri="https://wiki.acme.example/security/mcp-servers",  # optional, used in SARIF
))

@server_check
def check_scope(server):
    if ...:
        yield Finding(rule=ACME001, file=server.file, location=server.pointer, message="...")
```

| Decorator | Receives | Use it for |
| --- | --- | --- |
| `@server_check` | a `Server`: `name`, `command`, `args`, `env`, `url`, `headers`, `raw` | anything about how a server is started or reached |
| `@text_check` | a `TextDocument`: `file`, `location`, `text` | tool descriptions, skill files, rule folders |
| `@config_check` | the parsed config and its display path | settings that apply to a whole file |

Everything a pack needs is in `kavach.plugin`. Other modules are internal and may change.

## Rules for rules

- **Ids** are 2 to 10 capitals or digits, then three digits: `ACME001`. The `KV` prefix is reserved for built-in rules, and duplicates across packs are refused.
- **Checks are pure.** No network, no subprocesses, no file writes. They get parsed data and return findings.
- **Secrets never reach output.** Pass anything credential-like through `redact()` before putting it in `evidence`.
- **Ship negative tests.** For every pattern you flag, test realistic text you must not flag.

## What happens when something goes wrong

Loading is transactional. If a pack fails to import, registers an invalid id, or registers nothing, everything it added is removed, a warning is printed, and the scan runs with the remaining rules. If a check raises during a scan, that one check is skipped for that input, the error is listed in the report, and every other rule still runs.

## Checking your pack

```bash
pip install -e ./my-pack
kavach plugins            # lists each pack, its rules, or why it did not load
kavach rules              # pack rules are marked [rule pack: name]
kavach scan ./fixtures
```

Turn packs off with `--no-plugins` or `KAVACH_NO_PLUGINS=1`.

## Security note

A rule pack is Python code, with the same access as any package you install. kavach loads only packages installed in its own environment, never files from the repository it scans. Install packs you trust, pin their versions, and review them like any other dependency.
