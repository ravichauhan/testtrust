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
4. Update `src/testtrust/rules.py`, `RULES.md`, `README.md`, and `CHANGELOG.md`.

## Releasing

Releases and packages are published automatically by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a `v*` tag is pushed:

1. Bump `version` in both `pyproject.toml` and `src/testtrust/__init__.py`.
2. Add a matching `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md`.
3. Commit and push to `main`, then create and push the tag:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
4. The workflow automatically:
   - Verifies the tag matches `pyproject.toml` and `testtrust.__version__`.
   - Runs `ruff`, `mypy --strict`, `pytest --cov`, builds wheel/sdist, and smoke-tests the wheel.
   - Publishes a **GitHub Release** with `.whl`, `.tar.gz`, `SHA256SUMS.txt`, and changelog notes.
   - Publishes a multi-arch container image to **GitHub Packages** (`ghcr.io/ravichauhan/testtrust`).
   - Publishes to **PyPI** via Trusted Publishing when the repository variable `PYPI_ENABLED` is set to `true`.
