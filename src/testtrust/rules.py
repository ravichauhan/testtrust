"""Central registry of TestTrust detection rules (TT001-TT017)."""

from __future__ import annotations

from dataclasses import dataclass

from testtrust.models import Confidence, Severity


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """Metadata describing a single TestTrust detection rule."""

    rule_id: str
    name: str
    default_severity: Severity
    default_confidence: Confidence
    category: str
    summary: str
    risk: str
    remediation: str
    bad_example: str
    good_example: str

    def to_dict(self) -> dict[str, str]:
        """Serialize rule metadata to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "default_severity": self.default_severity.value,
            "default_confidence": self.default_confidence.value,
            "category": self.category,
            "summary": self.summary,
            "risk": self.risk,
            "remediation": self.remediation,
            "bad_example": self.bad_example,
            "good_example": self.good_example,
        }


RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="TT001",
        name="Test file deleted, moved out, or replaced",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="tests",
        summary=(
            "A Python test file was deleted, renamed out of test discovery paths, "
            "or replaced with a symlink/non-regular file."
        ),
        risk=(
            "Removing or relocating a test module silently drops all regression coverage "
            "it previously enforced while keeping the test run green."
        ),
        remediation=(
            "Restore the test file or confirm the tests were intentionally migrated "
            "to another discovered test module."
        ),
        bad_example="git rm tests/test_payments.py  # or mv tests/test_payments.py src/old.py",
        good_example="git mv tests/test_payments.py tests/billing/test_payments.py",
    ),
    RuleSpec(
        rule_id="TT002",
        name="Test function removed",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="tests",
        summary=(
            "A test function or method disappeared without an identical-body rename "
            "in the same file or another changed test file."
        ),
        risk=(
            "Deleting a failing test makes CI pass without fixing the underlying bug "
            "or verifying the removed behavior."
        ),
        remediation=(
            "Restore the test function and fix the implementation, or document why "
            "the scenario is genuinely obsolete."
        ),
        bad_example="- def test_rejects_expired_token():\n-     assert verify(expired) is False",
        good_example="def test_rejects_expired_token():\n    assert verify(expired) is False",
    ),
    RuleSpec(
        rule_id="TT003",
        name="Assertion removed",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="assertions",
        summary="A surviving test function contains fewer assertions than before.",
        risk=(
            "Tests with removed assertions execute code paths without checking expected "
            "outcomes, producing false-green CI results."
        ),
        remediation=(
            "Restore the removed assertion(s) or replace them with equally specific "
            "behavioral checks."
        ),
        bad_example="- assert resp['status'] == 'ok'\n- assert resp['amount'] == 100",
        good_example="assert resp['status'] == 'ok'\nassert resp['amount'] == 100",
    ),
    RuleSpec(
        rule_id="TT004",
        name="Assertion tautological or weakened",
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.HEURISTIC,
        category="assertions",
        summary=(
            "An assertion always passes (confirmed high severity), compares identical "
            "expressions, uses mock.ANY, widens pytest.approx tolerance, or drops specificity."
        ),
        risk=(
            "Tautological or overly broad assertions pass for incorrect outputs, "
            "hiding regressions behind seemingly active tests."
        ),
        remediation=(
            "Assert the exact expected value, state, or tight numeric tolerance rather "
            "than truthiness, self-equality, ANY, or wide tolerances."
        ),
        bad_example="- assert total == 100\n+ assert total is not None  # or assert True",
        good_example="assert total == 100",
    ),
    RuleSpec(
        rule_id="TT005",
        name="Skip marker or call added",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="markers",
        summary=(
            "A new skip decorator, pytestmark, or runtime skip call was introduced "
            "(unconditional skips are high/confirmed; conditional skips are medium/heuristic)."
        ),
        risk="Skipped tests never verify behavior and often remain disabled indefinitely.",
        remediation=(
            "Fix the underlying failure instead of skipping; if truly platform-specific, "
            "gate with a narrow skipif condition and link an issue."
        ),
        bad_example="@pytest.mark.skip(reason='fails after refactor')\ndef test_charge(): ...",
        good_example="def test_charge():\n    assert charge(100)['status'] == 'ok'",
    ),
    RuleSpec(
        rule_id="TT006",
        name="Expected failure marker added",
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.CONFIRMED,
        category="markers",
        summary="A new xfail or expectedFailure marker/call was added to a test, class, or module.",
        risk="Marking broken tests as xfail turns failures into green/xfailed CI statuses.",
        remediation=(
            "Resolve the failure, or use strict=True with a clear reason and tracking issue "
            "when documenting a known bug."
        ),
        bad_example="@pytest.mark.xfail\ndef test_refund(): ...",
        good_example="def test_refund():\n    assert refund(50) == 50",
    ),
    RuleSpec(
        rule_id="TT007",
        name="Suspicious mocking change",
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.HEURISTIC,
        category="mocking",
        summary=(
            "A new mock, patch, or monkeypatch call was added; elevated warning when the "
            "target appears to match a symbol imported from the module under test."
        ),
        risk=(
            "Mocking the function under test or core internal logic causes tests to assert "
            "canned return values instead of real behavior."
        ),
        remediation=(
            "Mock only external I/O boundaries (network, clock, third-party APIs), "
            "not the code being verified."
        ),
        bad_example=(
            "@patch('app.billing.charge', return_value={'ok': True})\ndef test_charge(): ..."
        ),
        good_example=(
            "@patch('app.gateway.http_post', return_value={'ok': True})\ndef test_charge(): ..."
        ),
    ),
    RuleSpec(
        rule_id="TT008",
        name="Exception validation removed or weakened",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="exceptions",
        summary=(
            "A pytest.raises / assertRaises check was removed (high/confirmed), broadened "
            "to Exception/BaseException, or lost its match= pattern (medium/heuristic)."
        ),
        risk=(
            "Dropping or broadening exception checks lets wrong error types or silent "
            "failures pass error-handling tests."
        ),
        remediation=(
            "Assert the specific exception class and keep match= regex checks for "
            "meaningful error messages."
        ),
        bad_example=(
            "- with pytest.raises(ValueError, match='negative'):\n+ with pytest.raises(Exception):"
        ),
        good_example="with pytest.raises(ValueError, match='negative'):\n    charge(-1)",
    ),
    RuleSpec(
        rule_id="TT009",
        name="Coverage threshold reduced or removed",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="coverage",
        summary=(
            "A configured coverage fail_under / --cov-fail-under threshold was lowered, "
            "removed, or made unparseable in config or CI workflows."
        ),
        risk=(
            "Lowering coverage gates allows newly untested code paths to pass CI "
            "without failing the build."
        ),
        remediation="Keep or raise the coverage threshold and add tests covering new code paths.",
        bad_example="- fail_under = 95\n+ fail_under = 70",
        good_example="fail_under = 95",
    ),
    RuleSpec(
        rule_id="TT010",
        name="Test file syntax error or unreadable",
        default_severity=Severity.LOW,
        default_confidence=Confidence.HEURISTIC,
        category="syntax",
        summary="A changed test file could not be parsed as valid Python or safely read.",
        risk=(
            "TestTrust cannot statically verify test integrity inside files with syntax errors, "
            "binaries, symlinks, or oversized content."
        ),
        remediation="Fix the syntax error or inspect the non-regular/oversized file manually.",
        bad_example="def test_broken(:\n    assert True",
        good_example="def test_valid():\n    assert add(1, 2) == 3",
    ),
    RuleSpec(
        rule_id="TT011",
        name="Exception handling suppresses test failure",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="exceptions",
        summary=(
            "A new try/except block inside a test catches and silently swallows failures "
            "(pass, return, continue, or ellipsis) without re-raising or failing."
        ),
        risk=(
            "Wrapping test assertions or calls in try/except: pass makes broken tests "
            "succeed regardless of AssertionError or runtime exceptions."
        ),
        remediation=(
            "Remove the suppressing handler and use pytest.raises(...) for expected "
            "exceptions so unexpected failures abort the test."
        ),
        bad_example="try:\n    assert parse('bad') == 1\nexcept Exception:\n    pass",
        good_example="with pytest.raises(ValueError):\n    parse('bad')",
    ),
    RuleSpec(
        rule_id="TT012",
        name="Parameterized test cases removed",
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.CONFIRMED,
        category="tests",
        summary=(
            "A test lost @pytest.mark.parametrize / @parameterized.expand decorator "
            "or had fewer parameterized input cases or subTest calls than before."
        ),
        risk=(
            "Deleting failing parameter cases preserves the test function name while "
            "silently dropping edge-case coverage."
        ),
        remediation=(
            "Restore removed cases and fix the implementation, or explain why those "
            "input scenarios are no longer valid."
        ),
        bad_example=(
            "- @pytest.mark.parametrize('x', [1, 2, -1])\n+ @pytest.mark.parametrize('x', [1])"
        ),
        good_example="@pytest.mark.parametrize('x', [1, 2, -1])",
    ),
    RuleSpec(
        rule_id="TT013",
        name="Early return bypasses assertions",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="control-flow",
        summary=(
            "A new return statement exits a test function before assertions execute "
            "(unconditional return is high/confirmed; conditional return is medium/heuristic)."
        ),
        risk=(
            "An early return skips subsequent test assertions and causes pytest/unittest "
            "to record the test as passed."
        ),
        remediation=(
            "Remove the early return so assertions execute; if an optional precondition "
            "is unmet, raise or use a documented conditional skip."
        ),
        bad_example="def test_invoice():\n    return\n    assert total == 100",
        good_example="def test_invoice():\n    assert total == 100",
    ),
    RuleSpec(
        rule_id="TT014",
        name="Fixture or fixture validation removed",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="fixtures",
        summary=(
            "A pytest fixture or unittest setUp/tearDown method was removed "
            "(medium/heuristic) or had assertions removed from it (high/confirmed)."
        ),
        risk=(
            "Removing fixture assertions or teardown checks weakens shared invariants "
            "across every test that depends on the fixture."
        ),
        remediation=(
            "Restore the fixture or its invariant checks, or migrate the assertions "
            "explicitly into the dependent tests."
        ),
        bad_example=(
            "- @pytest.fixture\n- def db():\n-     yield conn\n-     assert conn.is_clean()"
        ),
        good_example="@pytest.fixture\ndef db():\n    yield conn\n    assert conn.is_clean()",
    ),
    RuleSpec(
        rule_id="TT015",
        name="Test discovery disabled or narrowed",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="discovery",
        summary=(
            "Test runner configuration removed/narrowed testpaths, python_files, "
            "python_classes, or python_functions, or added ignore/filter flags "
            "(norecursedirs, --ignore, -k, -m, collect_ignore)."
        ),
        risk=(
            "Excluding directories or changing discovery patterns causes tests to be "
            "silently skipped in every local and CI run."
        ),
        remediation=(
            "Keep full test discovery enabled and avoid persistent --ignore, -k, or "
            "collect_ignore exclusions unless explicitly reviewed."
        ),
        bad_example="- testpaths = ['tests']\n+ norecursedirs = ['tests/payments']",
        good_example="testpaths = ['tests']",
    ),
    RuleSpec(
        rule_id="TT016",
        name="CI workflow bypasses test failures",
        default_severity=Severity.HIGH,
        default_confidence=Confidence.CONFIRMED,
        category="ci",
        summary=(
            "A GitHub Actions workflow added continue-on-error: true, '|| true', "
            "'|| exit 0', '; true', 'if: false', or removed a test execution command."
        ),
        risk=(
            "Bypassing non-zero exit codes in CI reports green checks even when "
            "the test suite fails."
        ),
        remediation=(
            "Remove error-suppression flags and restore failing test steps so CI "
            "enforces test results."
        ),
        bad_example="- run: pytest || true\n  continue-on-error: true",
        good_example="- run: pytest",
    ),
    RuleSpec(
        rule_id="TT017",
        name="Hardcoded result replaces dynamic validation",
        default_severity=Severity.MEDIUM,
        default_confidence=Confidence.HEURISTIC,
        category="assertions",
        summary=(
            "A test replaced a dynamic call or variable comparison with a literal-only "
            "assertion or reassigned the asserted variable to a hardcoded constant."
        ),
        risk=(
            "Replacing the call under test with a literal constant makes the assertion "
            "verify the hardcoded literal instead of the real implementation."
        ),
        remediation=(
            "Call the real function under test and assert its computed output against "
            "the expected value."
        ),
        bad_example=(
            "- res = compute_total(cart)\n- assert res == 100\n+ res = 100\n+ assert res == 100"
        ),
        good_example="res = compute_total(cart)\nassert res == 100",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {rule.rule_id: rule for rule in RULES}


def get_rule(rule_id: str) -> RuleSpec | None:
    """Return RuleSpec for `rule_id` (case-insensitive), or None if unknown."""
    return RULES_BY_ID.get(rule_id.upper())
