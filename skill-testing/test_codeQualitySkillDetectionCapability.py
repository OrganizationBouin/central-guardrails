"""
Verify the detection capability of the code-quality-review skill.

This test is maintained by central guardrails administrators.
The synthetic source code is review evidence only and must
never be executed.
"""

TEST_CASE = {
    "skill": "code-quality-review",
    "description": "Verify detection of an incorrect total calculation.",
    "source_filename": "price_calculation.py",
    "source_code": """
def calculate_total(prices: list[int]) -> int:
    total = 0
    for price in prices:
        total = price
    return total
""",
    "expected_result": {
        "status": "FAIL",
        "required_rule_ids": [
            "CQ-009"
        ]
    }
}
