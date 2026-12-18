# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-18

### Added
- Central rule registry (`src/testtrust/rules.py`) with unique IDs, severity, confidence, risk explanations, remediation guidance, and examples for `TT001`–`TT017`.
- `TT007` enhancement: flags new mocks targeting symbols imported from the module under test.
- `TT011`: detects `try/except` blocks that silently suppress test failures (`pass`, `return`, `continue`, `...`, bare `except:`).
- `TT012`: detects removed `@pytest.mark.parametrize` / `@parameterized.expand` decorators, reduced literal case counts, and dropped `subTest` calls.
- `TT013`: detects unconditional (`high`/`confirmed`) and conditional (`medium`/`heuristic`) early `return` statements bypassing assertions.
- `TT014`: detects removed fixtures / `setUp` / `tearDown` methods and removed assertions inside surviving fixtures.
- `TT015`: detects disabled/narrowed test discovery (`testpaths`, `python_files`, `python_classes`, `python_functions`, `norecursedirs`, `--ignore`, `-k`, `-m`, and `conftest.py` `collect_ignore`).
- `TT016`: detects CI workflow test-failure bypasses (`continue-on-error: true`, `|| true`, `|| exit 0`, `; true`, `if: false`, and removed test commands).
- `TT017`: detects hardcoded literal assertions replacing dynamic checks and asserted variables switched from calls to hardcoded constants.
- Cross-file identical-body test move matching in `scanner.py` to avoid false `TT002` findings when splitting test files.
- Repository configuration loader (`src/testtrust/config.py`) supporting `.testtrust.toml` and `[tool.testtrust]` in `pyproject.toml` with strict validation and symlink/size guards.
- Line-independent JSON baseline support (`src/testtrust/baseline.py`) with `--baseline` and `--write-baseline`.
- CLI commands and flags: `--staged`, `--fail-on`, `--format sarif`, `--config`, `--exclude-rule`, `--exclude-path`, `--output`, `testtrust rules`, `testtrust explain <RULE_ID>`, and `testtrust init`.
- SARIF 2.1.0 formatter (`format_sarif`) for GitHub Code Scanning.
- `.pre-commit-hooks.yaml` for staged pre-commit integration and hardened `action.yml` using `env:` inputs.
- Self-contained demonstration (`demo/run_demo.sh`, `demo/terminal-recording.txt`, `demo/render_gif.py`, `docs/assets/demo.gif`) and reproducible benchmarks (`demo/benchmark.py`, `demo/fp_benchmark.py`).
- Open-source documentation and templates: `RULES.md`, `ROADMAP.md`, `CODE_OF_CONDUCT.md`, issue templates, and PR template.

## [0.1.0] - 2026-12-18

### Added
- Initial MVP release of `testtrust` CLI (`testtrust scan --base <ref> --format terminal|json|markdown --strict`).
- AST + Git diff rules `TT001`–`TT010`: deleted/renamed-out/typechanged test files, removed tests (including `async def`), removed assertions, tautological and weakened assertions (including `mock.ANY` and `pytest.approx` tolerance checks), unconditional and conditional skips, `xfail` markers, suspicious mocking changes, removed/broadened exception validation and `match=` removal, coverage threshold regressions (`pyproject.toml`, `.coveragerc`, `setup.cfg`, `tox.ini`, `pytest.ini`, `.github/workflows/*.yml|yaml`), and syntax/unreadable file reporting.
- Hardened read-only Git wrapper supporting committed, staged, and unstaged changes, renames, and diverged branch `merge-base` resolution.
- Safe Rich terminal, JSON, and Markdown PR-comment formatters with ANSI/BiDi/markup/HTML sanitization.
- Reusable composite GitHub Action (`action.yml`), CI workflow (`.github/workflows/ci.yml`), and automated release workflow (`.github/workflows/release.yml`) publishing GitHub Releases (wheel, sdist, `SHA256SUMS.txt`), multi-arch GHCR container packages (`Dockerfile`), and optional PyPI Trusted Publishing (gated by `PYPI_ENABLED=true`).
- Automated pytest suite covering unit, integration, security, and CLI scenarios at >95% branch+line coverage.
