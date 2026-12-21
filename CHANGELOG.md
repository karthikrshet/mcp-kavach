# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-22

### Added

- **GitHub Marketplace action.** `uses: karthikrshet/mcp-kavach@v1` with no configuration scans the repository and fails on high or critical findings.
- Pull request **annotations** on changed files, so findings appear even where SARIF upload is not allowed.
- **Rug-pull checks in CI** through the new `diff-old` and `diff-new` inputs.
- Action **outputs**: `findings`, `critical`, `high`, `highest-severity`, `sarif-file`.
- A `python-version` input.
- A workflow that moves the `v1` tag to each new 1.x release.

### Changed

- The action runs in its own virtual environment and no longer changes the job's Python.
- Every action input reaches the shell through environment variables, so none can inject commands.
- SARIF upload is skipped automatically on pull requests from forks, which receive a read-only token.
- The action is tested on Linux, macOS and Windows runners.

## [0.3.0] - 2026-12-20

### Added

- **`kavach diff OLD NEW`** compares two snapshots of a server's tools and flags risky changes between versions, the "rug pull" pattern where a trusted server later adds instructions for the model. It accepts tool manifests, raw `tools/list` responses and bare lists, and supports every output format, line numbers and `--fail-on`.
- **KV601** an upgrade adds text that trips any agent-facing text rule (critical). Each new pattern is reported, even under a rule that already fired on the old text.
- **KV602** a tool description changed (low), **KV603** a tool gained a parameter (medium), **KV604** a new tool appeared (low).
- A rug-pull example in `examples/rug-pull`.

### Fixed

- KV504 missed exfiltration instructions whose payload path contains a dot, such as `send ~/.aws/credentials to https://...`. It now stops only at a sentence boundary.

## [0.2.0] - 2026-12-20

### Added

- **Baselines.** `--write-baseline FILE` records today's findings and `--baseline FILE` hides them, so CI fails only on new issues. Fingerprints ignore line numbers, so editing other parts of a file does not resurface old findings. Baselines never store evidence. The GitHub Action takes a `baseline` input.
- **More clients:** Zed (`context_servers`, both command styles), OpenAI Codex CLI (`~/.codex/config.toml`, Python 3.11+), Gemini CLI (`.gemini/settings.json`, including `httpUrl`) and Cline (`cline_mcp_settings.json`).
- **KV203** TLS certificate checks disabled (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `--insecure` and similar).
- **KV304** Tools run without confirmation (Cline `alwaysAllow` and `autoApprove`, Gemini CLI `trust`). High severity when the list includes tools that write, delete, send or execute.
- **KV305** Claude Code `enableAllProjectMcpServers`, which starts every server in a cloned repository without asking.
- Each finding now carries a stable `fingerprint` in JSON output and SARIF.
- CodeQL and OpenSSF Scorecard workflows, contributor pre-commit hooks and citation metadata.

### Security

- A JSON file nested thousands of levels deep no longer crashes the scan. Previously one such file in a repository stopped every other file from being scanned, which could blind CI.
- Content nested deeper than 64 levels is now reported as not scanned, so text cannot be hidden below the depth limit unnoticed.
- A failure while scanning one file is recorded as an error and the scan continues with the rest.

## [0.1.0] - 2026-12-20

### Added

- `kavach scan` for Claude Desktop, Claude Code, Cursor, Windsurf and VS Code MCP configs, skill files, agent instruction files and tool manifests.
- 17 rules across six families: secrets, supply chain, transport, execution, filesystem scope, and agent-facing text.
- Detection of instructions hidden in Unicode tag characters, with the hidden text decoded in the report.
- Text, JSON, SARIF 2.1.0 and Markdown output.
- `--fail-on`, `--min-severity` and `--ignore` options, plus per-server `x-kavach-ignore` and inline `kavach-ignore` comments.
- GitHub Action and pre-commit hook.
- Supports Python 3.10 and newer (3.9 reached end of life in October 2025).

[1.0.0]: https://github.com/karthikrshet/mcp-kavach/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/karthikrshet/mcp-kavach/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/karthikrshet/mcp-kavach/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/karthikrshet/mcp-kavach/releases/tag/v0.1.0
