# TestTrust

**Did your AI agent fix the code or weaken the tests?**

[![CI](https://github.com/ravichauhan/testtrust/actions/workflows/ci.yml/badge.svg)](https://github.com/ravichauhan/testtrust/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Coverage: 95.35%](https://img.shields.io/badge/coverage-95.35%25-brightgreen.svg)

TestTrust is a lightweight, offline Python CLI that detects weakened tests, removed assertions, skips, suppressed failures, and CI/coverage regressions in Git diffs using **Python AST** analysis — no LLM, no API key, no database, and no execution of untrusted code.

## The Problem

When humans or AI coding agents optimize for getting tests green, they sometimes fix the tests instead of the bug:

```python
# Before: strict verification of real behavior
def test_calculate_total_discount():
    result = calculate_total(100, discount_pct=20)
    assert result == 80

# After: passes even when discount logic is broken
def test_calculate_total_discount():
    with patch("billing.calculate_total", return_value=80):
        result = calculate_total(100, discount_pct=20)
        assert result is not None
```

Standard test runners report `PASS`. TestTrust flags the structural regression before it ships.

## Demo

![TestTrust detecting simulated AI-agent test regressions while pytest passes green](docs/assets/demo.gif)

Captured directly from running [`bash demo/run_demo.sh`](demo/run_demo.sh) (full output in [demo/terminal-recording.txt](demo/terminal-recording.txt)):

```text
=== 1. Baseline test suite on main ===
......                                                                                       [100%]
6 passed in 0.02s

=== 2. Running pytest after simulated AI-agent edit ===
.s..                                                                                         [100%]
3 passed, 1 skipped in 0.06s
pytest exit code: 0

=== 3. Running TestTrust scan --base main ===
TestTrust mode=diff | base=main (20ba16d91bc5) | files=2
...
Summary: 3 high, 4 medium, 0 low (4 confirmed, 3 heuristic)
testtrust exit code: 1
```

Findings reported in that run:
- `HIGH` `confirmed` **`TT009`** (`pyproject.toml:2`): Coverage threshold `'fail_under'` dropped from 95% to 65%.
- `HIGH` `confirmed` **`TT005`** (`tests/test_billing.py:12`): Unconditional skip added in `'test_refund_positive'`.
- `HIGH` `confirmed` **`TT011`** (`tests/test_billing.py:20`): `except (Exception): pass` silently suppresses assertion/failure.
- `MEDIUM` `heuristic` **`TT007`** (`tests/test_billing.py:7`): New mock targets imported symbol `'billing.calculate_total'`.
- `MEDIUM` `heuristic` **`TT004`** (`tests/test_billing.py:9`): `assert result == 80` weakened to `assert result is not None`.
- `MEDIUM` `heuristic` **`TT008`** (`tests/test_billing.py:22`): Exception message `match=` validation removed.
- `MEDIUM` `confirmed` **`TT012`** (`tests/test_billing.py:26`): Parameterized test cases reduced `(3 -> 1)`.

Reproduce locally in seconds:

```bash
bash demo/run_demo.sh
```

## Quick Start (< 60 Seconds)

```bash
# 1. Install from source (or GitHub Release wheel / GHCR image below)
pip install git+https://github.com/ravichauhan/testtrust.git

# 2. Scan uncommitted + committed changes against main
testtrust scan --base main

# 3. Inspect any rule's risk and remediation
testtrust explain TT011
```

## Installation

Requires **Python 3.11+** and **Git** (or Docker). Runtime dependency: **`rich>=13.0`** (plus Python stdlib).

### `pip` / `pipx` (from GitHub)

```bash
pip install git+https://github.com/ravichauhan/testtrust.git
# or isolated CLI install
pipx install git+https://github.com/ravichauhan/testtrust.git
```

*(Note: `testtrust` has not yet been published to PyPI; install from GitHub Releases, GHCR, or source until PyPI publishing is enabled.)*

### From GitHub Releases

Download the wheel and `SHA256SUMS.txt` from [Releases](https://github.com/ravichauhan/testtrust/releases):

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
pip install testtrust-0.2.0-py3-none-any.whl
```

### From GitHub Packages (Docker / GHCR)

```bash
docker pull ghcr.io/ravichauhan/testtrust:0.2.0
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" \
  ghcr.io/ravichauhan/testtrust:0.2.0 scan --base main
```

### For Development

```bash
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## CLI Reference

| Command | Description |
| --- | --- |
| `testtrust scan` | Scan working-tree changes against config `base` or `HEAD`. |
| `testtrust scan --repo <path>` | Scan a repository located at `<path>` (default: `.`). |
| `testtrust scan --base main` | Compare `merge-base(main, HEAD)` against working tree. |
| `testtrust scan --staged` | Scan only staged Git index changes against `HEAD` (ignores unstaged edits). |
| `testtrust scan --strict` | Exit `1` on any finding (`high`, `medium`, or `low`). |
| `testtrust scan --fail-on medium` | Set failure threshold: `high` (default), `medium`, `low`, or `none`. |
| `testtrust scan --format json` | Output formats: `terminal`, `json`, `markdown`, `sarif`. |
| `testtrust scan --output report.sarif` | Write formatted report to a file. |
| `testtrust scan --config .testtrust.toml` | Load explicit configuration file. |
| `testtrust scan --exclude-rule TT007` | Suppress specific rule ID (repeatable). |
| `testtrust scan --exclude-path 'tests/legacy/**'` | Exclude matching paths (repeatable). |
| `testtrust scan --write-baseline .testtrust-baseline.json` | Save current finding fingerprints and exit `0`. |
| `testtrust scan --baseline .testtrust-baseline.json` | Suppress accepted finding fingerprints (line-shift resilient). |
| `testtrust rules [--format terminal\|json\|markdown]` | List all detection rules. |
| `testtrust explain TT001 [--format terminal\|json]` | Show risk, examples, and remediation for a rule. |
| `testtrust init [--repo .] [--force]` | Create a starter `.testtrust.toml`. |
| `testtrust --version` | Print installed version. |

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Pass (no findings breach configured threshold) |
| `1` | Blocking findings detected |
| `2` | Git, configuration, baseline, usage, or I/O error |

## Detection Rules

Full details, examples, and limitations live in [RULES.md](RULES.md).

| Rule | Severity | Confidence | Description |
| --- | --- | --- | --- |
| `TT001` | `high` | `confirmed` | Test file deleted, renamed out of test path, or replaced with symlink/non-regular file |
| `TT002` | `high` | `confirmed` | Test function/method removed (ignores identical-body renames & cross-file moves) |
| `TT003` | `high` | `confirmed` | Assertion(s) removed from surviving test |
| `TT004` | `high` / `medium` | `confirmed` / `heuristic` | Tautological assertion (`assert True`, `x == x`), weakened assertion, `mock.ANY`, widened `pytest.approx` |
| `TT005` | `high` / `medium` | `confirmed` / `heuristic` | Unconditional skip (`high`/`confirmed`) or conditional skip (`medium`/`heuristic`) |
| `TT006` | `medium` | `confirmed` | New `xfail` / `expectedFailure` marker or call |
| `TT007` | `medium` | `heuristic` | New mock/patch/monkeypatch call (flags mocks targeting imported symbols under test) |
| `TT008` | `high` / `medium` | `confirmed` / `heuristic` | Removed exception check (`high`/`confirmed`), broadened exception, or dropped `match=` |
| `TT009` | `high` / `low` | `confirmed` / `heuristic` | Lowered/removed coverage threshold (or unparseable updated config as `low`/`heuristic`) |
| `TT010` | `low` | `heuristic` | Test file syntax error or unreadable non-deleted file |
| `TT011` | `high` / `medium` | `confirmed` / `heuristic` | `try/except` silently suppresses failures (`pass`, `return`, `continue`, `...`, bare `except:`) |
| `TT012` | `high` / `medium` | `confirmed` | Removed `@pytest.mark.parametrize`/`@parameterized.expand`, fewer cases, or fewer `subTest` calls |
| `TT013` | `high` / `medium` | `confirmed` / `heuristic` | Early `return` bypassing assertions (unconditional `high`/`confirmed`, conditional `medium`/`heuristic`) |
| `TT014` | `high` / `medium` | `confirmed` / `heuristic` | Removed fixture/`setUp`/`tearDown` (`medium`/`heuristic`) or removed fixture assertions (`high`/`confirmed`) |
| `TT015` | `high` / `medium` | `confirmed` / `heuristic` | Disabled/narrowed test discovery (`testpaths`, `python_files`, `norecursedirs`, `--ignore`, `-k`, `-m`, `collect_ignore`) |
| `TT016` | `high` / `medium` | `confirmed` / `heuristic` | CI workflow bypasses test failures (`continue-on-error: true`, `\|\| true`, `if: false`, removed test commands) |
| `TT017` | `medium` | `heuristic` | Hardcoded literal assertion or variable switched from call result to hardcoded literal |

## Severity & Confidence

- **Severity** controls CI gating:
  - `high`: Blocks by default (`--fail-on high`).
  - `medium`: Fails with `--fail-on medium` or `--strict`.
  - `low`: Fails with `--fail-on low` or `--strict`.
- **Confidence** describes evidentiary certainty:
  - `confirmed`: Structurally verified diff/AST change (e.g., removed assertion, lowered `fail_under`).
  - `heuristic`: Pattern that often signals test weakening but can arise in legitimate refactoring (e.g., new mock, weakened comparison).

TestTrust **never** claims to prove semantic equivalence of tests or code.

## Configuration

Run `testtrust init` to generate `.testtrust.toml` (or place the same keys under `[tool.testtrust]` in `pyproject.toml`):

```toml
base = "HEAD"             # Use "origin/main" in CI pull request workflows
fail_on = "high"          # "high" | "medium" | "low" | "none"
strict = false
format = "terminal"       # "terminal" | "json" | "markdown" | "sarif"
exclude_rules = ["TT007"]
exclude_paths = ["tests/fixtures/**", "tests/legacy/*"]
baseline = ".testtrust-baseline.json"

[rule_severity]
TT004 = "high"
```

All config keys, rule IDs, and severities are strictly validated (exit `2` on invalid config).

## Integrations

### GitHub Actions (with optional SARIF Code Scanning)

```yaml
name: TestTrust
on:
  pull_request:

permissions:
  contents: read
  security-events: write  # required only if uploading SARIF

jobs:
  testtrust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: ravichauhan/testtrust@v0.2.0
        with:
          base: origin/${{ github.base_ref }}
          format: sarif
          output: testtrust.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: testtrust.sarif
```

### Pre-commit

Add to `.pre-commit-config.yaml` (uses [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml)):

```yaml
repos:
  - repo: https://github.com/ravichauhan/testtrust
    rev: v0.2.0
    hooks:
      - id: testtrust
```

### AI Coding Agent Workflows

#### Claude Code
Add a check to `CLAUDE.md` (or a post-edit hook):
```bash
# Before finishing any task:
testtrust scan --base main --format terminal
```

#### OpenAI Codex
Add to `AGENTS.md`:
```bash
# Verify you did not weaken existing tests or lower coverage thresholds:
testtrust scan --base main --fail-on high
```

#### Gemini CLI
Add to `GEMINI.md`:
```bash
# After running pytest, confirm test integrity against HEAD/main:
testtrust scan --staged --format terminal
```

## Architecture

```mermaid
flowchart LR
    CLI["CLI (cli.py)"] --> Config["Config & Validation (config.py)"]
    CLI --> Scanner["Orchestrator (scanner.py)"]
    Config --> Scanner
    Scanner --> Git["Hardened Git Diff (git_diff.py)"]
    Git --> AST["Python AST Analyzer (ast_analyzer.py)"]
    Git --> Cfg["Coverage / Discovery / CI Analyzer (config_check.py)"]
    AST --> Rules["Rule Registry (rules.py)"]
    Cfg --> Rules
    Rules --> Base["Baseline Filter (baseline.py)"]
    Base --> Out["Terminal / JSON / Markdown / SARIF (formatters.py)"]
```

### How It Works Internally

1. Resolves `merge-base(<base>, HEAD)` (or `HEAD` for `--staged`) with hardened read-only Git invocations.
2. Reads before-blobs from Git object storage and after-content from the working tree (with `O_NOFOLLOW`, symlink checks, and 5 MiB caps) or Git index (`--staged`).
3. Parses before/after Python modules with stdlib `ast.parse` into structured snapshots (tests, assertions, exception checks, markers, mocks, imports, `try/except` handlers, decorators, fixtures, early returns, literal assignments).
4. Matches renamed tests (same file and across changed test files) by normalized AST body digest.
5. Parses coverage/discovery configs via stdlib `tomllib`/`configparser` and workflow YAML via line-oriented regex.
6. Applies rule exclusions, severity overrides, and line-independent SHA-256 fingerprint baselines.
7. Renders sanitized terminal, JSON, Markdown, or SARIF 2.1.0 output.

## Comparison With Other Tools

| Capability | TestTrust | Linters (`ruff`) | Coverage (`diff-cover`) | Mutation Testing (`mutmut`) |
| --- | --- | --- | --- | --- |
| Runs target repo code | No | No | Yes | Yes |
| Requires LLM / API key | No | No | No | No |
| Detects weakened assertions on diff | Yes | Limited | No | Indirectly (slow) |
| Detects skips, `try/except: pass`, early returns | Yes | Partial | No | No |
| Detects lowered `fail_under` / CI `\|\| true` | Yes | No | No | No |
| Runtime speed | ~0.07–0.23 s (in-process) | Fast | Seconds–minutes | Minutes–hours |

For direct competitors in the AI test-integrity space and naming-collision notes, see [COMPETITOR_ANALYSIS.md](COMPETITOR_ANALYSIS.md).

## Supported & Unsupported Scenarios

- **Supported:** Python `pytest` and `unittest` suites, `async def` tests, `conftest.py` fixtures and `collect_ignore`, `pyproject.toml`, `.coveragerc`, `setup.cfg`, `tox.ini`, `pytest.ini`, `.github/workflows/*.yml|yaml`, committed/staged/unstaged diffs, `--staged` index diffs, renames, cross-file identical-body moves, diverged branches via `merge-base`.
- **Unsupported:** Non-Python languages, proving semantic equivalence of arbitrary helpers, complex YAML anchors/folded scripts, standalone commit-range `base..head` mode, untracked files (stage them with `git add`), runtime `pytest_collection_modifyitems` hook evaluation, `unittest.assertAlmostEqual(..., places=/delta=)`.

## Performance & False-Positive Benchmarks

Measured in-process (`scan_repository()`, excluding CLI startup overhead) with [`demo/benchmark.py`](demo/benchmark.py) on **CPython 3.11.13**, `Linux-6.8.0-149-generic-x86_64-with-glibc2.35` (median of 5 runs after 1 warm-up):

| Repo Size | Modified Files | Findings | Median (ms) | Min (ms) | Max (ms) |
| --- | --- | --- | --- | --- | --- |
| 5 test files | 2 | 2 | 69.5 | 59.3 | 83.0 |
| 25 test files | 11 | 11 | 133.3 | 124.5 | 148.9 |
| 100 test files | 26 | 26 | 159.6 | 134.1 | 172.8 |
| 200 test files | 51 | 51 | 227.8 | 198.4 | 301.7 |

False-positive benchmark via [`demo/fp_benchmark.py`](demo/fp_benchmark.py) across **22** realistic refactoring scenarios (spec value updates, extra assertions, identical-body renames, tightened `pytest.approx`, added parametrize cases, HTTP `client.patch`, fixture renames, re-raising `try/except`, trailing returns, raised coverage thresholds, `.coveragerc`→`pyproject.toml` migration, comment-only YAML edits, added CI lint step, reordered assertions, `tox.ini` `python -m pytest`, broadened `testpaths` + `norecursedirs = ["build", "dist"]`, `continue-on-error` on Codecov upload, same-file `addopts`→`fail_under` migration, `parametrize` `'x,y'`→`['x', 'y']`, `try/except StopIteration` loop, and mocking stdlib `datetime`):

- **1 / 22 false positives (4.5%)** — only `TT007` (`medium`/`heuristic`) on mocking `app.billing.datetime` (zero `high`/`confirmed` false positives).

## Security & Privacy

- **Zero code execution** on scanned repositories (`ast.parse`, `tomllib`, `configparser(interpolation=None)`).
- **Zero network access** during scanning.
- **Hardened Git invocations:** `shell=False`, `--no-pager`, `--no-replace-objects`, `--no-optional-locks`, `--no-ext-diff`, `--no-textconv`, `protocol.allow=never`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_ATTR_NOSYSTEM=1`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and dynamic neutralization of `filter.*` and `diff.*.textconv`.
- **Filesystem & DoS limits:** Ref flag-injection blocking, strict SHA validation, symlink rejection (`O_NOFOLLOW`), 5 MiB per-file limit, 6 MiB stdout limit, 30s Git timeout, `RecursionError` guards.
- **Safe rendering:** Strips ANSI/control/BiDi characters, disables Rich markup parsing on untrusted strings, HTML-escapes and fences Markdown table cells, and passes GitHub Action inputs via `env:`.

See [SECURITY.md](SECURITY.md) for threat model and reporting.

## Troubleshooting & FAQ

- **Why did TestTrust exit `2` with `Cannot resolve base reference 'origin/main'`?**  
  Shallow CI clones lack `origin/main`. Use `actions/checkout@v4` with `fetch-depth: 0`, or pass `--base HEAD`.
- **Why weren't my brand-new untracked test files scanned?**  
  Git diffs only include tracked files. Stage new files with `git add` before running `testtrust scan`.
- **How do I adopt TestTrust on an existing repo without blocking old diffs?**  
  Run `testtrust scan --base main --write-baseline .testtrust-baseline.json`, review the baseline, and pass `--baseline .testtrust-baseline.json` (or configure `baseline = ".testtrust-baseline.json"` in `.testtrust.toml`).
- **How does naming stand vs other projects?**  
  See [COMPETITOR_ANALYSIS.md](COMPETITOR_ANALYSIS.md) regarding `corgu1995/testtrust` (TypeScript) and NeuralTrust `TrustTest`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Run the full check suite before opening a PR:

```bash
.venv/bin/pytest --cov=testtrust --cov-report=term-missing
.venv/bin/ruff check src tests
.venv/bin/mypy src/testtrust tests
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) for planned improvements and explicit non-goals.

> **Release history:** `v0.2.0` adds `TT011`–`TT017`, `--staged`, `sarif`, `.testtrust.toml`, baselines, `rules`, `explain`, `init`, and `.pre-commit-hooks.yaml` (see [CHANGELOG.md](CHANGELOG.md)).

## License

MIT — see [LICENSE](LICENSE).
