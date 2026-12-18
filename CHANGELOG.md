# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- Initial MVP release of `testtrust` CLI (`testtrust scan --base <ref> --format terminal|json|markdown --strict`).
- AST + Git diff rules `TT001`–`TT010`: deleted/renamed-out/typechanged test files, removed tests (including `async def`), removed assertions, tautological and weakened assertions (including `mock.ANY` and `pytest.approx` tolerance checks), unconditional and conditional skips, `xfail` markers, suspicious mocking changes, removed/broadened exception validation and `match=` removal, coverage threshold regressions (`pyproject.toml`, `.coveragerc`, `setup.cfg`, `tox.ini`, `pytest.ini`, `.github/workflows/*.yml|yaml`), and syntax/unreadable file reporting.
- Hardened read-only Git wrapper supporting committed, staged, and unstaged changes, renames, and diverged branch `merge-base` resolution.
- Safe Rich terminal, JSON, and Markdown PR-comment formatters with ANSI/BiDi/markup/HTML sanitization.
- Reusable composite GitHub Action (`action.yml`), CI workflow (`.github/workflows/ci.yml`), and automated release workflow (`.github/workflows/release.yml`) publishing GitHub Releases (wheel, sdist, `SHA256SUMS.txt`), multi-arch GHCR container packages (`Dockerfile`), and optional PyPI Trusted Publishing (gated by `PYPI_ENABLED=true`).
- Automated pytest suite covering unit, integration, security, and CLI scenarios at >95% branch+line coverage.
