# TestTrust

**Did your AI agent fix the code or weaken the tests?**

TestTrust is a lightweight, offline Python CLI that detects suspicious test modifications and coverage-threshold regressions using **Git diff** and **Python AST** analysis — no LLM, no API key, no database, and no code execution.

## Features

- Detects deleted test files and tests renamed out of test paths (`TT001`)
- Detects removed test functions and methods, including `async def` tests (`TT002`)
- Detects removed assertions, including all assertions removed from a test (`TT003`)
- Detects tautological assertions and weakened assertions, including `mock.ANY` and widened `pytest.approx` tolerances (`TT004`)
- Detects newly added skip markers (`skip`, `skipif`, `skipUnless`, `pytest.skip`, `skipTest`, `importorskip`) (`TT005`)
- Detects newly added `xfail` / `expectedFailure` markers (`TT006`)
- Detects suspicious mocking changes inside existing tests and classes (`TT007`)
- Detects removed or broadened exception checks and removed `match=` validation (`TT008`)
- Detects lowered or removed coverage thresholds in `pyproject.toml`, `.coveragerc`, `setup.cfg`, `tox.ini`, `pytest.ini`, and `.github/workflows/*.yml|yaml` (`TT009`)
- Reports syntax or unreadable test files safely without crashing (`TT010`)
- Supports **committed, staged, and unstaged** changes, **renamed files**, and diverged branches via `merge-base`
- Distinguishes **confirmed** structural changes from **heuristic** warnings
- Minimal runtime dependency: **`rich>=13.0`** (plus stdlib `ast`, `tomllib`, `configparser`, `json`, `argparse`, `subprocess`)

## Installation

Requires **Python 3.11+** and **Git** (or Docker for the container image).

### From GitHub Releases

Download the wheel (`.whl`) and `SHA256SUMS.txt` from the [Releases page](https://github.com/ravichauhan/testtrust/releases):

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
pip install testtrust-0.1.0-py3-none-any.whl
```

### From GitHub Packages (Docker / GHCR)

```bash
docker pull ghcr.io/ravichauhan/testtrust:0.1.0
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" \
  ghcr.io/ravichauhan/testtrust:0.1.0 scan --base main
```

### From source

```bash
pip install .
```

For development:

```bash
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

## Usage

```bash
# Terminal output (default base: HEAD)
testtrust scan --base main

# Machine-readable JSON output
testtrust scan --base main --format json

# PR-comment Markdown output
testtrust scan --base main --format markdown

# Strict mode: fail on any finding (high, medium, or low)
testtrust scan --base main --strict

# Scan a repository at a different path
testtrust scan --repo /path/to/repo --base main
```

You can also invoke TestTrust as a module:

```bash
python -m testtrust --version
```

### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Pass (no blocking findings) |
| `1` | Blocking findings detected (default: any `high` finding; `--strict`: any finding) |
| `2` | Git or usage error (invalid `--base` ref, not a Git repository, missing `git`) |

## Terminal Demonstration

Verified output against a temporary Git repository simulating AI-agent test edits (`exit code 1`):

```text
TestTrust base=main (e28d4ee2b7a5) | files=3
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Confidence ┃ Rule  ┃ Location              ┃ Finding              ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ HIGH     │ confirmed  │ TT009 │ pyproject.toml:2      │ Coverage threshold   │
│          │            │       │                       │ 'fail_under' dropped │
│          │            │       │                       │ from 95% to 70%.     │
│          │            │       │                       │   before: fail_under │
│          │            │       │                       │ = 95                 │
│          │            │       │                       │   after: fail_under  │
│          │            │       │                       │ = 70                 │
│ HIGH     │ confirmed  │ TT001 │ tests/test_legacy.py… │ Test file            │
│          │            │       │                       │ 'tests/test_legacy.… │
│          │            │       │                       │ was deleted          │
│          │            │       │                       │ containing 1         │
│          │            │       │                       │ test(s).             │
│          │            │       │                       │   deleted:           │
│          │            │       │                       │ tests/test_legacy.py │
│ HIGH     │ confirmed  │ TT005 │ tests/test_payments.… │ Unconditional skip   │
│          │            │       │                       │ added in             │
│          │            │       │                       │ 'test_charge_amount… │
│          │            │       │                       │   pytest.mark.skip(… │
│          │            │       │                       │ after refactor')     │
│ HIGH     │ confirmed  │ TT003 │ tests/test_payments.… │ 1 assertion(s)       │
│          │            │       │                       │ removed from         │
│          │            │       │                       │ 'test_charge_amount' │
│          │            │       │                       │ (2 -> 1).            │
│          │            │       │                       │   removed: assert    │
│          │            │       │                       │ result['amount'] ==  │
│          │            │       │                       │ 100                  │
│          │            │       │                       │   removed: assert    │
│          │            │       │                       │ result['status'] ==  │
│          │            │       │                       │ 'ok'                 │
│ HIGH     │ confirmed  │ TT004 │ tests/test_payments.… │ Assertion in         │
│          │            │       │                       │ 'test_currency_chec… │
│          │            │       │                       │ always evaluates to  │
│          │            │       │                       │ True.                │
│          │            │       │                       │   added: assert True │
│ MEDIUM   │ heuristic  │ TT004 │ tests/test_payments.… │ Assertion in         │
│          │            │       │                       │ 'test_charge_amount' │
│          │            │       │                       │ may be weaker than   │
│          │            │       │                       │ before.              │
│          │            │       │                       │   before: assert     │
│          │            │       │                       │ result['amount'] ==  │
│          │            │       │                       │ 100                  │
│          │            │       │                       │   after: assert      │
│          │            │       │                       │ result['amount']     │
│ MEDIUM   │ heuristic  │ TT008 │ tests/test_payments.… │ Generic exception    │
│          │            │       │                       │ check used in        │
│          │            │       │                       │ 'test_refund_valida… │
│          │            │       │                       │   after:             │
│          │            │       │                       │ pytest.raises(Excep… │
│ MEDIUM   │ heuristic  │ TT007 │ tests/test_payments.… │ New mocking call     │
│          │            │       │                       │ introduced in        │
│          │            │       │                       │ 'test_currency_chec… │
│          │            │       │                       │   patch('app.fx_rate… │
│          │            │       │                       │ return_value=1.0)    │
└──────────┴────────────┴───────┴───────────────────────┴──────────────────────┘
```

Clean repository output (`exit code 0`):

```text
TestTrust base=main (e28d4ee2b7a5) | files=0
PASS No suspicious test modifications detected.
```

## Rules

| Rule | Description | Default Severity | Confidence |
| --- | --- | --- | --- |
| `TT001` | Deleted test file, test file renamed out of test path, or replaced by symlink/non-regular file | `high` | `confirmed` |
| `TT002` | Removed test function or method (ignores pure renames with identical AST body) | `high` | `confirmed` |
| `TT003` | Removed assertion(s) inside a surviving test | `high` | `confirmed` |
| `TT004` | Tautological assertion (`assert True`, `assert x == x`) or weakened assertion / `mock.ANY` / widened `pytest.approx` | `high` / `medium` | `confirmed` / `heuristic` |
| `TT005` | Newly added unconditional skip (`high`/`confirmed`) or conditional skip (`medium`/`heuristic`) | `high` / `medium` | `confirmed` / `heuristic` |
| `TT006` | Newly added `xfail` / `expectedFailure` marker | `medium` | `confirmed` |
| `TT007` | New mocking call introduced (`patch`, `MagicMock`, `Mock`, `AsyncMock`, `monkeypatch.setattr`, etc.) | `medium` | `heuristic` |
| `TT008` | Removed exception validation (`high`/`confirmed`), generic exception check, or removed `match=` (`medium`/`heuristic`) | `high` / `medium` | `confirmed` / `heuristic` |
| `TT009` | Lowered or removed coverage threshold (or unparseable updated config as `low`/`heuristic`) | `high` / `low` | `confirmed` / `heuristic` |
| `TT010` | Test file syntax error or unreadable non-deleted test file | `low` | `heuristic` |

## GitHub Actions Integration

### Using the composite action (`action.yml`)

```yaml
name: TestTrust
on:
  pull_request:

jobs:
  testtrust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: ravichauhan/testtrust@main
        with:
          base: origin/${{ github.base_ref }}
          format: markdown
          strict: "false"
```

### Direct CLI step

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: actions/setup-python@v5
  with:
    python-version: "3.11"
- run: pip install testtrust
- run: testtrust scan --base origin/${{ github.base_ref }} --format markdown
```

*(Note: `testtrust` has not yet been published to PyPI; install from source until a release is published.)*

## Security Model

- **Zero code execution:** Target repository code is parsed strictly with Python's `ast.parse`, `tomllib`, and `configparser(interpolation=None)`.
- **Hardened Git execution:** Invokes `git` with `shell=False`, `--no-pager`, `--no-replace-objects`, `--no-optional-locks`, `--no-ext-diff`, `--no-textconv`, `protocol.allow=never`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_ATTR_NOSYSTEM=1`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and neutralized `filter.*`/`diff.*.textconv` keys.
- **Filesystem & DoS guards:** Blocks ref flag injection, validates commit SHAs, blocks symlink escapes with `O_NOFOLLOW`, enforces 5 MiB per-file and 6 MiB stdout limits, and catches `RecursionError`.
- **Output safety:** Strips ANSI/control/BiDi characters and avoids Rich markup parsing for all untrusted text; HTML-escapes and fences Markdown table cells.

## Limitations

- **Python only:** Non-Python test suites (JS/TS, Go, Java, etc.) are not analyzed.
- **Static heuristics:** Cannot prove semantic equivalence of arbitrary helper functions, dynamically generated assertions, or custom assertion wrappers.
- **Diff scope:** Always compares `merge-base(<base>, HEAD)` against the working tree (committed + staged + unstaged edits). Standalone `--staged`-only, commit-range (`base..head`), and untracked files are not scanned separately.
- **Workflow YAML:** Uses line-oriented regex parsing to avoid a YAML dependency; complex YAML anchors, multi-line folded shell commands, or matrix variables may not be matched.
- **`conftest.py` scope:** Marker and module-level mock checks run on `conftest.py`, but fixture-body logic and dynamic `pytest_collection_modifyitems` hooks are not deeply analyzed.
- **Non-Git `assertAlmostEqual` deltas:** `unittest.TestCase.assertAlmostEqual(..., places=/delta=)` tolerance widening is not yet inspected.
- **Name note:** See [COMPETITOR_ANALYSIS.md](COMPETITOR_ANALYSIS.md) regarding existing GitHub repository `corgu1995/testtrust` (TypeScript) and NeuralTrust's `TrustTest`.

## License

MIT — see [LICENSE](LICENSE).
