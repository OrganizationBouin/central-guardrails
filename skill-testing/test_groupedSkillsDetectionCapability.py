"""
Verify that skills retain their detection capabilities
when executed together in a grouped review.

This test is maintained by central guardrails administrators.

The test runner must dynamically discover active skills
and reuse their dedicated test cases and expected results.
"""

TEST_CASE = {
    "description": (
        "Verify that grouped skill execution preserves "
        "individual skill detection capabilities."
    ),
    "skill_selection": "all_enabled_application_skills",
    "execution_modes": [
        "individual",
        "grouped"
    ],
    "test_requirements": {
        "require_dedicated_test_for_each_skill": True,
        "require_all_expected_rule_ids": True,
        "require_expected_review_status": True,
        "require_complete_skill_results": True,
        "allow_missing_expected_findings": False
    }
}
