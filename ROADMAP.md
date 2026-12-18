# Roadmap

TestTrust stays deliberately small, deterministic, offline, and focused on test integrity. Items below are prioritized by practical developer value.

## Shipped in `v0.2.0`

- 17 deterministic AST, Git diff, discovery, and CI rules (`TT001`–`TT017`) with `confirmed` vs `heuristic` confidence labels.
- Cross-file test move/rename matching to prevent false removals when splitting test modules.
- CLI commands: `scan` (`--base`, `--staged`, `--strict`, `--fail-on`, `--format terminal|json|markdown|sarif`, `--config`, `--exclude-rule`, `--exclude-path`, `--baseline`, `--write-baseline`, `--output`), `rules`, `explain`, `init`, `--version`.
- Repository-level `.testtrust.toml` / `[tool.testtrust]` configuration and line-independent JSON baselines.
- Composite GitHub Action (`action.yml`), `.pre-commit-hooks.yaml`, automated GitHub Releases, and GHCR container package workflow.
- Self-contained demo script, terminal recording, animated GIF, and reproducible performance & false-positive benchmarks.

## Near-Term (v0.2.x)

- **PyPI publication:** Enable Trusted Publishing once the package name decision (`testtrust` vs distinct alternative) is finalized.
- **Commit-range scanning:** Support `testtrust scan --range base..head` for auditing historical PRs without checking out working trees.
- **Richer fixture/hook analysis:** Inspect `pytest_collection_modifyitems` hooks in `conftest.py` for dynamic skip/deselect calls.
- **`unittest.TestCase.assertAlmostEqual` deltas:** Detect widened `places=` / `delta=` tolerances on par with `pytest.approx`.

## Medium-Term (v0.3.x)

- **Inline suppression comments:** Narrow, auditable `# testtrust: ignore TT007 reason=...` comments requiring a justification string.
- **Optional YAML parser extra:** Opt-in `testtrust[yaml]` extra for complex multi-line GitHub Actions anchors and matrix expressions (keeping core deps minimal).
- **Multi-repository CI summary:** Optional aggregate Markdown comment helper for monorepos.

## Non-Goals

- Becoming a general-purpose linter, formatter, or LLM evaluation framework.
- Running target repository tests or executing untrusted code.
- Requiring an LLM, API key, database, or cloud account.
