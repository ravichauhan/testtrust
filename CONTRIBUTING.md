# Contributing to TestTrust

Thanks for your interest in improving TestTrust!

## Development Setup

Requirements: Python 3.11+ and Git.

```bash
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## Verification Checks

Run all checks before opening a pull request:

```bash
.venv/bin/pytest --cov=testtrust --cov-report=term-missing
.venv/bin/ruff check src tests
.venv/bin/mypy src/testtrust tests
uv build --offline
```

Requirements for PRs:
- Minimum **95%** combined branch/line coverage.
- Zero `ruff` and `mypy --strict` errors.
- No new runtime dependencies without strong justification.
- Never execute code from scanned repositories or introduce network access during scanning.
- Include positive, negative, and edge-case tests for every rule change.

## Adding or Updating a Rule

1. Document the rule ID (`TT0xx`), default severity, and confidence (`confirmed` vs `heuristic`).
2. Minimize false positives — prefer `heuristic` / `medium` when intent cannot be proven structurally.
3. Escape/sanitize all dynamic strings in terminal and Markdown formatters.
4. Update `README.md` and `CHANGELOG.md`.
