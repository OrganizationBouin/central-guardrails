"""Deterministic reporting boundary tests; no network calls or real secrets."""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "scripts/security_review.py"
# The engine is a CLI with top-level WIF initialization. Extract only the
# actual pure validation functions, rather than executing the CLI on import.
tree = ast.parse(ENGINE.read_text(encoding="utf-8"))
names = {"build_location_evidence", "validated_location", "validate_review", "reporting_eligibility", "parse_strict_json",
         "reject_duplicate_keys", "reject_json_constant", "report_location", "render_detailed_findings"}
namespace = {"re": re, "sys": sys, "os": os, "json": json, "subprocess": subprocess, "hashlib": hashlib}
exec(compile(ast.Module(body=[node for node in tree.body
                             if (isinstance(node, ast.FunctionDef) and node.name in names)
                             or (isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "REPORT_GUIDANCE" for target in node.targets))],
                        type_ignores=[]), str(ENGINE), "exec"), namespace)
index = namespace["build_location_evidence"]
location = namespace["validated_location"]
validate = namespace["validate_review"]
PATH = "src/example.py"
DIFF = f"diff --git a/{PATH} b/{PATH}\n--- /dev/null\n+++ b/{PATH}\n@@ -0,0 +1,3 @@\n+one\n+two\n+three\n"
SENTINELS = ["SYNTHETIC arbitrary password value", "synthetic@example.invalid",
             "::warning::synthetic injection", "<img src=x>", "SYNTHETIC_KEY_1234"]


def finding(path=PATH, start=1, end=2, rule="SEC-001"):
    return {"rule_id": rule, "severity": "HIGH", "description": SENTINELS[0],
            "risk": SENTINELS[1], "recommendation": " ".join(SENTINELS[2:]),
            "file_path": path, "line_start": start, "line_end": end}


class ReportingTests(unittest.TestCase):
    def test_new_file(self):
        self.assertEqual(index(DIFF, "application", {}), {PATH: [(1, 3)]})

    def test_valid_location(self):
        self.assertEqual(location(finding(), index(DIFF, "application", {})),
                         {"file_path": PATH, "line_start": 1, "line_end": 2})

    def test_unknown_file(self):
        self.assertIsNone(location(finding("missing.py"), index(DIFF, "application", {})))

    def test_unknown_location(self):
        self.assertIsNone(location(finding(None, None, None), index(DIFF, "application", {})))

    def test_out_of_range(self):
        self.assertIsNone(location(finding(PATH, 2, 4), index(DIFF, "application", {})))

    def test_file_only(self):
        self.assertEqual(location(finding(PATH, None, None), index(DIFF, "application", {}))["file_path"], PATH)

    def test_single_line(self):
        self.assertIsNotNone(location(finding(PATH, 3, None), index(DIFF, "application", {})))

    def test_gap_between_hunks(self):
        diff = DIFF.replace("--- /dev/null", f"--- a/{PATH}").replace("-0,0 +1,3", "-1,0 +1,3")
        diff += "@@ -20,1 +23,1 @@\n-old\n+new\n"
        evidence = index(diff, "application", {})
        self.assertEqual(evidence[PATH], [(1, 3), (23, 23)])
        self.assertIsNone(location(finding(PATH, 2, 23), evidence))

    def test_malformed_hunk(self):
        self.assertFalse(index(DIFF.replace("+1,3 @@", "+1,99 @@"), "application", {}))

    def test_duplicate_section(self):
        self.assertFalse(index(DIFF + DIFF, "application", {}))

    def test_deleted_file(self):
        diff = f"diff --git a/{PATH} b/{PATH}\n--- a/{PATH}\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
        self.assertFalse(index(diff, "application", {}))

    def test_unsupported_paths(self):
        for path in ("../escape.py", "a//b.py", "a b.py", "a<bad>.py", "/absolute.py"):
            with self.subTest(path=path):
                self.assertFalse(index(DIFF.replace(PATH, path), "application", {}))

    def test_renamed_file(self):
        self.assertFalse(index(DIFF.replace(f"a/{PATH}", "a/old.py"), "application", {}))

    def test_no_newline_marker(self):
        self.assertEqual(index(DIFF + "\\ No newline at end of file\n", "application", {})[PATH], [(1, 3)])

    def test_caller_workflow(self):
        evidence = index("", "application", {"application_workflow": "name: CI\non: pull_request\n"})
        self.assertIsNotNone(location(finding(".github/workflows/ci.yml", 2, None), evidence))
        self.assertIsNone(location(finding(".github/workflows/ci.yml", 3, None), evidence))

    def test_guardrails_snapshot(self):
        evidence = index("", "guardrails", {"guardrails_snapshot": {PATH: "a\nb"}})
        self.assertIsNotNone(location(finding(PATH, 2, 2), evidence))
        self.assertIsNone(location(finding(PATH, 3, None), evidence))

    def test_prose_never_copied(self):
        candidates = []
        status, findings = validate({"status": "FAIL", "findings": [finding()],
                                     "explanation": SENTINELS[0]},
                                    {"SEC-001": "SECRET_EXPOSURE"}, {"HIGH"},
                                    index(DIFF, "application", {}), candidates)
        self.assertEqual(status, "FAIL")
        self.assertEqual(findings, [{"rule_id": "SEC-001", "severity": "HIGH", "category": "SECRET_EXPOSURE"}])
        self.assertEqual(candidates[0]["location"]["file_path"], PATH)
        for marker in SENTINELS:
            self.assertNotIn(marker, str((findings, candidates)))

    def test_unknown_location_preserves_finding(self):
        candidates = []
        status, findings = validate({"status": "FAIL", "findings": [finding("unknown.py")],
                                     "explanation": "Synthetic"},
                                    {"SEC-001": "SECRET_EXPOSURE"}, {"HIGH"}, {}, candidates)
        self.assertEqual(status, "FAIL")
        self.assertEqual(len(findings), 1)
        self.assertIsNone(candidates[0]["location"])

    def test_structural_error_still_blocks(self):
        with self.assertRaises(SystemExit):
            validate({"status": "FAIL", "findings": [finding(PATH, True, None)], "explanation": "Synthetic"},
                     {"SEC-001": "SECRET_EXPOSURE"}, {"HIGH"})

    def test_pass_with_finding_still_blocks(self):
        with self.assertRaises(SystemExit):
            validate({"status": "PASS", "findings": [finding()], "explanation": "Synthetic"},
                     {"SEC-001": "SECRET_EXPOSURE"}, {"HIGH"})

    def run_mocked_cli(self, grouped, approved=False, visibility="private",
                       api_error=None, path=PATH, valid_location=True,
                       same_repository=True, clean=False):
        # Exercise real CLI, including manifest, output schema and summary.
        # All HTTP calls are intercepted; no token or real code is transmitted.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory in ("policies", "skills"):
                shutil.copytree(ROOT / directory, root / directory)
            manifest_path = root / "policies/application-manifest.json"
            manifest = json.loads(manifest_path.read_text())
            if grouped:
                for entry in manifest["skills"]:
                    entry["execution_group"] = "test-group"
            manifest_path.write_text(json.dumps(manifest))
            if approved:
                (root / "policies/reporting-policy.json").write_text(json.dumps({
                    "schema_version": 1, "approved_private_repositories": {"ExampleOrg/example-repo": 123}}))
            diff, context, summary, result = (root / n for n in ("diff", "context", "summary", "result"))
            diff.write_text(DIFF.replace(PATH, path))
            context.write_text(json.dumps({"control_context": {}, "pull_request_revision": {
                "base_sha": "a" * 40, "head_sha": "b" * 40,
                "head_repository": "ExampleOrg/example-repo" if same_repository else "OtherOrg/other-repo"}}))
            fail = {"status": "FAIL", "findings": [finding(path, 1, 2 if valid_location else 99)], "explanation": SENTINELS[0]}
            passed = {"status": "PASS", "findings": [], "explanation": SENTINELS[1]}
            queue = [passed if clean else fail, passed, passed, passed]

            def fake_http(request, **kwargs):
                url = request.full_url
                if url.startswith("https://example.invalid/oidc"):
                    data = {"value": "synthetic-oidc"}
                elif url.endswith("/oauth/token"):
                    data = {"access_token": "synthetic-access"}
                elif url.endswith("/messages"):
                    answer = dict(zip([entry["name"] for entry in manifest["skills"]], queue)) if grouped else queue.pop(0)
                    data = {"stop_reason": "end_turn", "content": [{"type": "text", "text": json.dumps(answer)}],
                            "usage": {"input_tokens": 1, "output_tokens": 1}}
                else:
                    raise AssertionError("Unexpected HTTP call")
                return io.BytesIO(json.dumps(data).encode())

            env = {"GUARDRAILS_JOB_SUMMARY": "1", "GITHUB_STEP_SUMMARY": str(summary),
                   "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/oidc",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-request"}
            for field in ("FEDERATION_RULE_ID", "ORGANIZATION_ID", "SERVICE_ACCOUNT_ID", "WORKSPACE_ID"):
                env["ANTHROPIC_" + field] = "synthetic"
            if approved:
                env.update(GITHUB_REPOSITORY="ExampleOrg/example-repo", GITHUB_REPOSITORY_ID="123",
                           GITHUB_SERVER_URL="https://github.com", GH_TOKEN="synthetic-token")
            output = io.StringIO()
            repo_data = {"id": 123, "full_name": "ExampleOrg/example-repo", "visibility": visibility, "private": visibility == "private"}
            with patch.dict(os.environ, env, clear=True), patch("urllib.request.urlopen", fake_http), \
                    patch("subprocess.check_output", return_value=json.dumps(repo_data), side_effect=api_error) as api, \
                    patch.object(sys, "argv", [str(ENGINE), str(diff), str(root), str(context), "application", str(result)]), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), self.assertRaises(SystemExit) as exit_result:
                runpy.run_path(str(ENGINE), run_name="__main__")
            detailed = approved and visibility == "private" and api_error is None
            expected = "DETAILED" if detailed else "STANDARD"
            self.assertEqual(api.call_count, int(approved))
            self.assertIn("Reporting eligibility: " + expected, output.getvalue())
            self.assertIn("Reporting level: " + expected, output.getvalue())
            self.assertEqual(exit_result.exception.code, 0 if clean else "Central Quality Gate: FAIL")
            report = json.loads(result.read_text())
            self.assertEqual(report["status"], "PASS" if clean else "FAIL")
            self.assertEqual(report["skills"]["security-review"]["findings"],
                             [] if clean else [{"rule_id": "SEC-001", "severity": "HIGH", "category": "SECRET_EXPOSURE"}])
            rendered = summary.read_text()
            published = output.getvalue() + rendered + result.read_text()
            self.assertIn("Central Quality Gate: " + ("PASS" if clean else "FAIL"), rendered)
            for marker in [path, *SENTINELS]:
                self.assertNotIn(marker, published)
            if detailed:
                self.assertIn("### Detailed findings", rendered)
                if not clean:
                    self.assertIn("**Rule description:** Exposure of secrets or credentials.", rendered)
                    self.assertIn("**Suggested remediation:** Remove hardcoded credentials or keys", rendered)
                    self.assertIn("**Risk:** Exposed credentials", rendered)
                    if valid_location and same_repository:
                        self.assertIn("#diff-" + hashlib.sha256(path.encode()).hexdigest() + "R1-R2", rendered)
                        self.assertIn("/compare/" + "a" * 40 + "..." + "b" * 40, rendered)
                    else:
                        self.assertIn("No publishable location available", rendered)
                self.assertNotIn("**Suggested remediation:**", output.getvalue() + result.read_text())
            else:
                self.assertNotIn("### Detailed findings", rendered)
                self.assertIn("Public-safe metadata only", rendered)
                self.assertNotIn("#diff-", rendered)

    def test_individual_cli(self):
        self.run_mocked_cli(False)

    def test_grouped_cli(self):
        self.run_mocked_cli(True)

    def test_eligible_private_individual(self):
        self.run_mocked_cli(False, approved=True)

    def test_eligible_private_grouped(self):
        self.run_mocked_cli(True, approved=True)

    def test_approved_public_still_metadata(self):
        self.run_mocked_cli(False, approved=True, visibility="public")

    def test_api_failure_still_metadata(self):
        self.run_mocked_cli(False, approved=True, api_error=subprocess.TimeoutExpired("gh", 10))

    def test_secret_like_filename_never_rendered(self):
        self.run_mocked_cli(False, approved=True, path="src/SYNTHETIC_KEY_1234.py")

    def test_invalid_location_keeps_guidance(self):
        self.run_mocked_cli(False, approved=True, valid_location=False)

    def test_cross_repository_location_omitted(self):
        self.run_mocked_cli(False, approved=True, same_repository=False)

    def test_private_pass(self):
        self.run_mocked_cli(True, approved=True, clean=True)

    def test_all_current_rules_have_approved_guidance(self):
        rules = {r.get("id", r.get("rule_id")): r["description"]
                 for path in (ROOT / "policies").glob("*-rules.json")
                 for r in json.loads(path.read_text())["rules"]}
        self.assertEqual(set(rules), set(namespace["REPORT_GUIDANCE"]))
        for description in rules.values():
            self.assertTrue(re.fullmatch(r"[A-Za-z0-9 ,.;:()/'-]{1,600}", description))

    def test_unsafe_catalog_description_omitted(self):
        item = {"rule_id": "SEC-001", "category": "SECRET_EXPOSURE", "severity": "HIGH", "location": None}
        rendered = "\n".join(namespace["render_detailed_findings"](
            {"security-review": [item]}, {"security-review": {"SEC-001": "<img src=x>"}}, {}, {}))
        self.assertIn("SEC-001", rendered)
        self.assertIn("Approved rule-level guidance is unavailable", rendered)
        self.assertNotIn("<img", rendered)

    def test_detailed_severity_order(self):
        low = {"rule_id": "SEC-001", "category": "SECRET_EXPOSURE", "severity": "LOW", "location": None}
        high = {"rule_id": "SEC-004", "category": "INJECTION", "severity": "HIGH", "location": None}
        rendered = "\n".join(namespace["render_detailed_findings"](
            {"security-review": [low, high]}, {"security-review": {"SEC-001": "Exposure of secrets.", "SEC-004": "Injection vulnerabilities."}}, {}, {}))
        self.assertLess(rendered.index("#### SEC-004"), rendered.index("#### SEC-001"))

    def test_caller_link_pinned(self):
        context = {"pull_request_revision": {"base_sha": "a" * 40, "head_sha": "b" * 40,
                   "head_repository": "ExampleOrg/example-repo"}, "application_workflow": "name: CI\non: pull_request\n"}
        location = {"file_path": ".github/workflows/ci.yml", "line_start": 2, "line_end": None}
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": "ExampleOrg/example-repo"}, clear=True):
            link = namespace["report_location"](location, {}, context)
        self.assertIn("/blob/" + "b" * 40 + "/.github/workflows/ci.yml#L2", link)


class ReportingPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.path = self.root / "policies/reporting-policy.json"
        self.path.parent.mkdir()
        self.repo = "ExampleOrg/example-repo"
        self.env = {"GITHUB_REPOSITORY": self.repo, "GITHUB_REPOSITORY_ID": "123",
                    "GITHUB_SERVER_URL": "https://github.com", "GH_TOKEN": "synthetic-token"}
        self.data = {"id": 123, "full_name": self.repo, "visibility": "private", "private": True}
        self.write_policy({self.repo: 123})

    def write_policy(self, approved):
        self.path.write_text(json.dumps({"schema_version": 1, "approved_private_repositories": approved}))

    def eligibility(self, expected, called, data=None, env=None, error=None):
        with patch.dict(os.environ, self.env if env is None else env, clear=True), \
                patch("subprocess.check_output", return_value=json.dumps(self.data if data is None else data), side_effect=error) as api:
            self.assertEqual(namespace["reporting_eligibility"](self.root), expected)
            self.assertEqual(api.call_count, int(called))
            if called:
                self.assertEqual(api.call_args.args[0], ["gh", "api", "--hostname", "github.com", f"repos/{self.repo}"])

    def test_approved_private(self):
        self.eligibility("DETAILED", True)

    def test_approved_public(self):
        self.eligibility("STANDARD", True, {**self.data, "visibility": "public", "private": False})

    def test_internal_is_not_private(self):
        self.eligibility("STANDARD", True, {**self.data, "visibility": "internal"})

    def test_unknown_visibility(self):
        self.eligibility("STANDARD", True, {k: v for k, v in self.data.items() if k != "visibility"})

    def test_inconsistent_visibility(self):
        self.eligibility("STANDARD", True, {**self.data, "private": False})

    def test_api_id_mismatch(self):
        self.eligibility("STANDARD", True, {**self.data, "id": 999})

    def test_api_name_mismatch(self):
        self.eligibility("STANDARD", True, {**self.data, "full_name": "OtherOrg/example-repo"})

    def test_no_approval(self):
        self.write_policy({})
        self.eligibility("STANDARD", False, env={**self.env, "GUARDRAILS_REPORTING_LEVEL": "DETAILED"})

    def test_policy_id_mismatch(self):
        self.write_policy({self.repo: 999})
        self.eligibility("STANDARD", False)

    def test_missing_policy(self):
        self.path.unlink()
        self.eligibility("STANDARD", False)

    def test_invalid_policy(self):
        for invalid in ('{', '{"schema_version":1,"schema_version":1,"approved_private_repositories":{}}',
                        '{"schema_version":true,"approved_private_repositories":{}}'):
            with self.subTest(invalid=invalid):
                self.path.write_text(invalid)
                self.eligibility("STANDARD", False)
        self.write_policy({self.repo: True})
        self.eligibility("STANDARD", False)

    def test_missing_runtime_identity(self):
        self.eligibility("STANDARD", False, env={k: v for k, v in self.env.items() if k != "GITHUB_REPOSITORY_ID"})

    def test_missing_token(self):
        self.eligibility("STANDARD", False, env={k: v for k, v in self.env.items() if k != "GH_TOKEN"})

    def test_api_failure(self):
        self.eligibility("STANDARD", True, error=subprocess.CalledProcessError(1, "gh"))
        self.eligibility("STANDARD", True, error=subprocess.TimeoutExpired("gh", 10))

    def test_unknown_host(self):
        self.eligibility("STANDARD", False, env={**self.env, "GITHUB_SERVER_URL": "https://example.invalid"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
