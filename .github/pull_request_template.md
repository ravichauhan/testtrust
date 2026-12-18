## Summary

Describe what changed and why.

## Checklist

- [ ] Added positive, negative, and edge-case tests for behavior/rule changes
- [ ] `.venv/bin/pytest --cov=testtrust --cov-report=term-missing` passes (>=95% coverage)
- [ ] `.venv/bin/ruff check src tests` passes with 0 errors
- [ ] `.venv/bin/mypy src/testtrust tests` passes with 0 errors
- [ ] No untrusted repository code execution or unnecessary runtime dependencies added
- [ ] Updated `README.md`, `RULES.md`, and/or `CHANGELOG.md` as appropriate
