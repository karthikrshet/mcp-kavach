## What this changes

## Checklist

- [ ] Tests cover what the change catches and what it must not flag
- [ ] `ruff check src tests`, `mypy` and `pytest` pass locally
- [ ] `docs/rules.md` regenerated if a rule changed (`python scripts/gen_rules_doc.py`)
- [ ] No secret values can reach any output format
