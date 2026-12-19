# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[0.1.0]: https://github.com/karthikrshet/mcp-kavach/releases/tag/v0.1.0
