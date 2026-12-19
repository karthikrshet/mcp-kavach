# Security Policy

mcp-kavach is a security tool, so we hold it to a higher bar than most projects.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| 0.1.x   | Security fixes until 0.3.0 |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report privately through [GitHub Security Advisories](https://github.com/karthikrshet/mcp-kavach/security/advisories/new), or email **karthik@codemyfyp.com** with the subject line `mcp-kavach security`.

Include:

- the version (`kavach --version`) and your OS
- a minimal config, skill file or tool manifest that reproduces the issue
- what you expected and what happened

You can expect an acknowledgement within 72 hours and a fix or mitigation plan within 14 days. We credit reporters in the release notes unless you ask us not to.

## What counts as a vulnerability

- A secret value, or more of it than the redacted prefix, appearing in any output format
- The scanner executing, importing, or connecting to anything it inspects
- A crafted input that crashes the scanner, hangs it, or makes it skip the rest of a scan
- A known attack pattern that a rule claims to cover but misses (a detection bypass)

Detection bypasses for new attack techniques are welcome as regular issues or pull requests if they are already public knowledge.

## Design guarantees

These are tested and treated as release blockers:

1. **Read-only.** The scanner opens files. It never runs commands, installs packages, or connects to servers.
2. **No network.** There is no network code in the package.
3. **Zero runtime dependencies.** Only the Python standard library, so there is no transitive supply chain.
4. **Secrets are redacted** before they reach any reporter. See `tests/test_end_to_end.py::test_no_secret_value_ever_reaches_output`.
5. **Bounded input.** Files over 2 MiB are skipped, symlinks are not followed during directory walks, and dependency folders such as `node_modules` are skipped.
