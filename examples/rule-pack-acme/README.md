# kavach-acme: an example rule pack

A minimal, working mcp-kavach rule pack. It adds one rule, `ACME001`, which flags MCP servers whose npm package is outside the scopes your security team approved.

```bash
pip install mcp-kavach ./examples/rule-pack-acme
kavach plugins          # acme  (kavach-acme 0.1.0)  1 rule(s): ACME001
kavach scan .           # ACME001 findings appear next to the built-in ones
```

Copy this folder to start your own pack. The full guide is in [docs/plugins.md](../../docs/plugins.md).
