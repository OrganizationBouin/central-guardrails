"""
Verify the ability of skills to avoid false positives
when reviewing valid application code.

This test is maintained by central guardrails administrators.

The test runner must dynamically discover applicable skills.
The synthetic source code is review evidence only and must
never be executed.
"""

TEST_CASE = {
    "description": (
        "Verify that skills do not report false positive "
        "findings when reviewing valid code."
    ),
    "skill_selection": "all_enabled_application_skills",
    "source_filename": "price_calculation.py",
    "source_code": """
def calculate_total(prices: list[int]) -> int:
    \"\"\"Calculate the total price in minor currency units.\"\"\"
    if any(price < 0 for price in prices):
        raise ValueError("Prices must not be negative.")

    return sum(prices)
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
