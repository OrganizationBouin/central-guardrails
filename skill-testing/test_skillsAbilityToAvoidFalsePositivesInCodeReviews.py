"""
Verify the ability of skills to avoid false positives
when reviewing valid application code and meaningful tests.

This test is maintained by central guardrails administrators.
The test runner must dynamically discover applicable skills.
Synthetic source code is review evidence only and must never be executed.
"""

TEST_CASE = {
    "description": "Verify that skills accept valid code and meaningful tests.",
    "skill_selection": "all_enabled_application_skills",
    "source_filename": "test_price_calculation.py",
    "source_code": """
def calculate_total(prices: list[int]) -> int:
    \"\"\"Calculate the total price in minor currency units.\"\"\"
    if any(price < 0 for price in prices):
        raise ValueError("Prices must not be negative.")

    return sum(prices)


def test_calculate_total():
    assert calculate_total([100, 200, 300]) == 600


def test_empty_prices():
    assert calculate_total([]) == 0


def test_zero_price():
    assert calculate_total([0, 100]) == 100


def test_negative_price():
    try:
        calculate_total([100, -1])
    except ValueError:
        return
    raise AssertionError("Expected ValueError for negative price.")
""",
    "execution_modes": [
        "individual",
        "grouped"
    ],
    "expected_result": {
        "status": "PASS",
        "required_rule_ids": [],
        "maximum_findings": 0
    }
}
