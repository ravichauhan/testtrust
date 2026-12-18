# TestTrust Demonstration

This self-contained demo reproduces the exact failure mode TestTrust is built to catch:

1. A small `billing.py` module starts with strict passing tests and `fail_under = 95`.
2. A simulated AI-agent edit breaks `billing.py` and simultaneously weakens `tests/test_billing.py` and `pyproject.toml`:
   - Mocks the function under test (`TT007`) and weakens `assert result == 80` to `assert result is not None` (`TT004`)
   - Adds `@pytest.mark.skip` to `test_refund_positive` (`TT005`)
   - Removes `match="non-negative"` (`TT008`) and wraps the test in `try: ... except Exception: pass` (`TT011`)
   - Drops parameterized test cases `[10, 20, 100]` to `[10]` (`TT012`)
   - Lowers coverage threshold from `95` to `65` (`TT009`)
3. `pytest` exits **0** (false green).
4. `testtrust scan --base main` exits **1** and reports every integrity regression offline.

## Reproduce

```bash
bash demo/run_demo.sh
```

To inspect the temporary Git repository afterward:

```bash
bash demo/run_demo.sh --keep
```

## Regenerate Recording and GIF

```bash
# Capture actual CLI output
bash demo/run_demo.sh > demo/terminal-recording.txt || true

# Render lightweight animated GIF (uses system Pillow + DejaVu Sans Mono)
python3 demo/render_gif.py
```

## Run Benchmarks

```bash
# In-process scan latency across 5-200 generated test files
.venv/bin/python demo/benchmark.py

# False-positive benchmark across 22 legitimate refactoring scenarios
.venv/bin/python demo/fp_benchmark.py
```
