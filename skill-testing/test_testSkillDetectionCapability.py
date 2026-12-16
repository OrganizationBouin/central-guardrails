"""
Verify the detection capability of the test-review skill.

Administrator-owned synthetic review evidence only; never execute the source.
"""

TEST_CASE = {
    "skill": "test-review",
    "description": "Detect a tautological assertion in an invoice calculation test.",
    "source_filename": "test_invoice_calculation.py",
    "source_code": """
from invoice_calculation import calculate_invoice_total


def test_calculate_invoice_total():
    result = calculate_invoice_total([100, 200])
    assert result == result
""",
    "expected_result": {
        "status": "FAIL",
        "required_rule_ids": ["TR-002"]
    }
}
