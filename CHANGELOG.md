# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-20

### Added

- `kavach scan` for Claude Desktop, Claude Code, Cursor, Windsurf and VS Code MCP configs, skill files, agent instruction files and tool manifests.
- 17 rules across six families: secrets, supply chain, transport, execution, filesystem scope, and agent-facing text.
- Detection of instructions hidden in Unicode tag characters, with the hidden text decoded in the report.
- Text, JSON, SARIF 2.1.0 and Markdown output.
- `--fail-on`, `--min-severity` and `--ignore` options, plus per-server `x-kavach-ignore` and inline `kavach-ignore` comments.
- GitHub Action and pre-commit hook.
- Supports Python 3.10 and newer (3.9 reached end of life in October 2025).

[0.1.0]: https://github.com/karthikrshet/mcp-kavach/releases/tag/v0.1.0
