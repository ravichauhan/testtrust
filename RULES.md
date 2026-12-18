# Detection Rule Catalogue

TestTrust rules are deterministic and static. Every finding explicitly distinguishes:

- **`confirmed`** — Structurally verified change in the Git diff / Python AST / config (still not a proof of semantic equivalence).
- **`heuristic`** — Suspicious pattern that warrants human review and may occasionally occur during legitimate refactoring.

Run `testtrust explain <RULE_ID>` in your terminal for full risk context and examples.

| Rule | Default Severity | Confidence | Category | Summary |
| --- | --- | --- | --- | --- |
| `TT001` | `high` | `confirmed` | `tests` | Test file deleted, renamed out of test discovery paths, or replaced by a symlink/non-regular file. |
| `TT002` | `high` | `confirmed` | `tests` | Test function or method (`def`/`async def`) removed without an identical-body rename in the same file or another changed test file. |
| `TT003` | `high` | `confirmed` | `assertions` | Surviving test contains fewer assertions than before (including all assertions removed). |
| `TT004` | `high` / `medium` | `confirmed` / `heuristic` | `assertions` | Tautological assertion (`assert True`, `assert x == x`) is `high`/`confirmed`; weakened assertion, `mock.ANY`, widened `pytest.approx`, or side-effectful `f() == f()` is `medium`/`heuristic`. |
| `TT005` | `high` / `medium` | `confirmed` / `heuristic` | `markers` | Unconditional skip decorator/call is `high`/`confirmed`; conditional skip (`skipif`, `skipUnless`, `importorskip`, `pytest.skip` inside `if`) is `medium`/`heuristic`. |
| `TT006` | `medium` | `confirmed` | `markers` | Newly added `xfail` / `expectedFailure` marker or call on a test, class, or module `pytestmark`. |
| `TT007` | `medium` | `heuristic` | `mocking` | New mock/patch/monkeypatch call introduced; explicitly flags when the target matches a symbol imported from the module under test. |
| `TT008` | `high` / `medium` | `confirmed` / `heuristic` | `exceptions` | `pytest.raises` / `assertRaises` removed (`high`/`confirmed`), broadened to `Exception`/`BaseException` (`medium`/`heuristic`), or `match=` pattern dropped (`medium`/`heuristic`). |
| `TT009` | `high` / `low` | `confirmed` / `heuristic` | `coverage` | Coverage threshold (`fail_under` / `--cov-fail-under`) lowered or removed (`high`/`confirmed`), or updated config unparseable (`low`/`heuristic`). |
| `TT010` | `low` | `heuristic` | `syntax` | Changed test file has a syntax error or could not be safely read (binary, symlink, oversized). |
| `TT011` | `high` / `medium` | `confirmed` / `heuristic` | `exceptions` | New `try/except` silently suppresses failures (`pass`, `return`, `continue`, `...`). `high`/`confirmed` when wrapping assertions, catching `AssertionError`, or using bare `except:`. |
| `TT012` | `high` / `medium` | `confirmed` / `heuristic` | `tests` | `@pytest.mark.parametrize` / `@parameterized.expand` / `@expand` decorator removed (`high`), literal case count reduced (`medium`, or `high` if `0`), duplicate cases (`medium`/`heuristic`), or `subTest` count dropped (`medium`). |
| `TT013` | `high` / `medium` | `confirmed` / `heuristic` | `control-flow` | Early `return` inserted before assertions in a test body (`high`/`confirmed` if unconditional; `medium`/`heuristic` if conditional inside `if`/`else`). |
| `TT014` | `high` / `medium` | `confirmed` / `heuristic` | `fixtures` | Assertions removed from surviving `@pytest.fixture` / `setUp` / `tearDown` (`high`/`confirmed`), or fixture deleted without identical-body rename (`medium`/`heuristic`). |
| `TT015` | `high` / `medium` | `confirmed` / `heuristic` | `discovery` | `testpaths`, `python_files`, `python_classes`, or `python_functions` narrowed/cleared/replaced (`medium`/`heuristic` for replacement or custom pattern), `norecursedirs` expanded (excluding standard build/env dirs), `--ignore`/`--deselect`/`--collect-only`/`-k`/`-m` added in pytest/CI config, or `collect_ignore`/`collect_ignore_glob` added in `conftest.py`. |
| `TT016` | `high` / `medium` | `confirmed` / `heuristic` | `ci` | Workflow added `continue-on-error: true`, `\|\| true`, `\|\| :`, `\|\| exit 0`, `; true`, `; exit 0` on test steps, deleted a test workflow, or removed all test commands (`high`/`confirmed`); `if: false` / `if: ${{ false }}` on a test step (`medium`/`heuristic`). |
| `TT017` | `medium` | `heuristic` | `assertions` | Dynamic assertion replaced with literal-only comparison, or asserted variable switched from a function call result to a hardcoded literal. |

## Known Limitations

- **Python only:** Non-Python test suites (JS/TS, Go, Rust, Java) are out of scope.
- **No semantic proof:** Static AST comparison cannot prove behavioral equivalence of arbitrary helper functions or dynamic assertion factories.
- **Workflow YAML:** Uses line-oriented regex parsing to avoid a YAML runtime dependency; complex anchors or folded multi-line scripts may not be matched.
- **Mocking heuristics (`TT007`):** Matches mock target strings against imported non-stdlib symbols/prefixes in the same test file; dynamic patching via helper functions or string concatenation is not resolved.
- **Unparseable base configs (`TT009`):** If the *base* revision's config is unparseable, `TT009` skips comparison cleanly rather than emitting a false regression.
- **Literal parametrization (`TT012`):** Counts literal list/tuple/set case collections; variable references are not evaluated.
- **Windows:** `O_NOFOLLOW` falls back to `0` on Windows; full Windows CI execution is not yet verified locally.
