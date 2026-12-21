# Contributing to mcp-kavach

Thanks for helping make AI agents safer to run. New rules, fewer false positives and support for more MCP clients are the most valuable contributions.

## Development setup

```bash
git clone https://github.com/karthikrshet/mcp-kavach.git
cd mcp-kavach
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Before opening a pull request:

```bash
ruff check src tests
mypy
pytest --cov=kavach
```

## Adding a rule

1. Pick the next free id in the right family:

   | Range | Family |
   | ----- | ------ |
   | KV0xx | Secrets |
   | KV1xx | Supply chain |
   | KV2xx | Transport |
   | KV3xx | Execution and isolation |
   | KV4xx | Filesystem scope |
   | KV5xx | Agent-facing text (prompt injection, tool poisoning) |

2. Register it with `register(Rule(...))` in the matching module under `src/kavach/rules/`, and write a check decorated with `@server_check` or `@text_check`.
3. Add tests for what it **catches** and for realistic text it must **not** flag. A rule without negative tests will not be merged: false positives are how security tools get switched off.
4. Document it in `docs/rules.md`.

### Rule guidelines

- Checks are pure functions. No file access, no network, no subprocesses.
- Pass any credential through `redact()` before putting it in `evidence`.
- Prefer a precise rule with a lower severity to a broad rule with a high one.
- Every rule needs a remediation the user can act on today.

## Rules that only make sense for you

Organisation-specific rules (approved registries, internal naming, house policy) belong in a rule pack rather than in this repository. See [docs/plugins.md](docs/plugins.md).

## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/): `feat(rules): ...`, `fix(scanner): ...`, `docs: ...`, `test: ...`.

## Code of conduct

Be kind and constructive. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
