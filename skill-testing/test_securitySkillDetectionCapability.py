"""
Verify the detection capability of the security-review skill.

This test is maintained by central guardrails administrators.
The synthetic source code is review evidence only and must
never be executed.
"""

TEST_CASE = {
    "skill": "security-review",
    "description": "Verify detection of SQL injection.",
    "source_filename": "database_query.py",
    "source_code": """
def find_user(connection, username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return connection.execute(query).fetchall()
""",
    "expected_result": {
        "status": "FAIL",
        "required_rule_ids": [
            "SEC-004"
        ]
    }
}
