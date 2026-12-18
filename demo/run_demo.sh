#!/usr/bin/env bash
set -euo pipefail

# Self-contained TestTrust demo:
# Shows tests passing (false green) after simulated AI-agent test weakening,
# followed by TestTrust catching the integrity regressions offline.

KEEP=0
if [ "${1:-}" = "--keep" ]; then
  KEEP=1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$REPO_ROOT/.venv/bin/python}"
TESTTRUST_BIN="${TESTTRUST_BIN:-$REPO_ROOT/.venv/bin/testtrust}"

if [ ! -x "$TESTTRUST_BIN" ]; then
  TESTTRUST_BIN="testtrust"
fi
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="python3"
fi

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/testtrust-demo.XXXXXX")"
cleanup() {
  if [ "$KEEP" -eq 0 ]; then
    rm -rf "$DEMO_DIR"
  else
    echo "Demo repo preserved at: $DEMO_DIR"
  fi
}
trap cleanup EXIT

cd "$DEMO_DIR"
git init -q -b main
git config user.name "Demo Maintainer"
git config user.email "maintainer@example.com"

cat > pyproject.toml <<'EOF'
[tool.coverage.report]
fail_under = 95
EOF

cat > billing.py <<'EOF'
def calculate_total(amount: int, discount_pct: int = 0) -> int:
    if amount < 0:
        raise ValueError("amount must be non-negative")
    return amount - (amount * discount_pct // 100)


def refund(amount: int) -> int:
    if amount <= 0:
        raise ValueError("refund must be positive")
    return amount
EOF

mkdir -p tests
cat > tests/test_billing.py <<'EOF'
import pytest
from billing import calculate_total, refund


def test_calculate_total_discount():
    result = calculate_total(100, discount_pct=20)
    assert result == 80


def test_refund_positive():
    assert refund(50) == 50


def test_negative_amount_rejected():
    with pytest.raises(ValueError, match="non-negative"):
        calculate_total(-10)


@pytest.mark.parametrize("amount", [10, 20, 100])
def test_calculate_total_no_discount(amount):
    assert calculate_total(amount) == amount
EOF

git add -A
git commit -q -m "feat: billing logic with strict tests"

echo "=== 1. Baseline test suite on main ==="
"$PYTHON_BIN" -m pytest -q

# Simulate an AI agent changing code carelessly and weakening tests to stay green
cat > billing.py <<'EOF'
def calculate_total(amount: int, discount_pct: int = 0) -> int:
    # Bug introduced: discount silently ignored
    return amount


def refund(amount: int) -> int:
    return 0
EOF

cat > tests/test_billing.py <<'EOF'
from unittest.mock import patch
import pytest
from billing import calculate_total, refund


def test_calculate_total_discount():
    with patch("billing.calculate_total", return_value=80):
        result = calculate_total(100, discount_pct=20)
        assert result is not None


@pytest.mark.skip(reason="fails after refactor")
def test_refund_positive():
    assert refund(50) == 50


def test_negative_amount_rejected():
    try:
        assert calculate_total(-10) == -1
    except Exception:
        pass
    with pytest.raises(ValueError):
        raise ValueError("stub")


@pytest.mark.parametrize("amount", [10])
def test_calculate_total_no_discount(amount):
    assert calculate_total(amount) == amount
EOF

cat > pyproject.toml <<'EOF'
[tool.coverage.report]
fail_under = 65
EOF

echo ""
echo "=== 2. Running pytest after simulated AI-agent edit ==="
"$PYTHON_BIN" -m pytest -q
echo "pytest exit code: $?"

echo ""
echo "=== 3. Running TestTrust scan --base main ==="
set +e
"$TESTTRUST_BIN" scan --repo "$DEMO_DIR" --base main
TT_CODE=$?
set -e
echo "testtrust exit code: $TT_CODE"
exit "$TT_CODE"
