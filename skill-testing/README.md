# Skill Testing

## Purpose

Skill testing verifies the behaviour and detection capabilities
of centrally managed AI review skills.

These tests are maintained by central guardrails administrators,
not application developers. They test the skills themselves,
not individual applications.

## Test Overview

| Test | Purpose |
|---|---|
| test_securitySkillDetectionCapability.py | Verify that the security skill detects known security vulnerabilities. |
| test_codeQualitySkillDetectionCapability.py | Verify that the code quality skill detects known code quality defects. |
| test_groupedSkillsDetectionCapability.py | Verify that skills retain their detection capabilities during grouped execution. |
| test_skillsAbilityToAvoidFalsePositivesInCodeReviews.py | Verify that skills do not report incorrect findings when reviewing valid code. |
| runSkillTests.py | Discover, execute and evaluate skill tests. |

## Running the Tests

1. Open the central-guardrails repository in GitHub.
2. Navigate to Actions.
3. Select Guardrails Quality Gate.
4. Select Run workflow.
5. Select the main branch.
6. Enable "Run skill regression tests instead of the platform AI review".
7. Start the workflow and inspect the results.

## Administration Guidelines

Run skill regression tests when:

- Introducing a new skill.
- Modifying an existing skill.
- Changing a rule catalog.
- Changing the AI model.
- Modifying the central control engine.
- Changing individual or grouped execution settings.

Each new application skill must have a dedicated test before
activation. The test must define synthetic review evidence
and expected results, including relevant rule identifiers.

The generic tests discover enabled application skills
automatically. Test evidence must be relevant to the
responsibilities of each skill.

## Test Coverage and Results

Dedicated test coverage is validated automatically.

AI-based regression testing is manually initiated by an
administrator. Administrators must verify that regression
tests pass before activating new or modified skills.

A successful regression test does not necessarily mean that
the reviewed synthetic code receives a PASS result.

For example, detecting an intentionally introduced security
vulnerability represents a successful regression test.

Synthetic source code is review evidence only and must
never be executed.

## Limitations

- Passing regression tests does not guarantee complete
  security or code quality coverage.
- AI review results may vary between executions.
- Grouped execution may affect detection capabilities.
- Individual execution remains the default.
- Successful AI regression testing is not automatically
  enforced as a prerequisite for skill activation.
- AI-based reviews complement, but do not replace,
  deterministic security and quality controls.

## Maintenance Principles

- Keep tests simple and understandable.
- Reuse the existing central control engine.
- Avoid duplicated test logic.
- Avoid unnecessary dependencies and complexity.
- Prioritize security and reliability over token savings.
- Keep administration separate from application development.
