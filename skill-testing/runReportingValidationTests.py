"""Deterministic reporting boundary tests; no network calls or real secrets."""
import ast
import contextlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "scripts/security_review.py"
# The engine is a CLI with top-level WIF initialization. Extract only the
# actual pure validation functions, rather than executing the CLI on import.
tree = ast.parse(ENGINE.read_text(encoding="utf-8"))
names = {"build_location_evidence", "validated_location", "validate_review"}
namespace = {"re": re, "sys": sys}
exec(compile(ast.Module(body=[node for node in tree.body
                             if isinstance(node, ast.FunctionDef) and node.name in names],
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

    def run_mocked_cli(self, grouped):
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
            diff, context, summary, result = (root / n for n in ("diff", "context", "summary", "result"))
            diff.write_text(DIFF)
            context.write_text(json.dumps({"control_context": {}}))
            fail = {"status": "FAIL", "findings": [finding()], "explanation": SENTINELS[0]}
            passed = {"status": "PASS", "findings": [], "explanation": SENTINELS[1]}
            queue = [fail, passed, passed, passed]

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
            output = io.StringIO()
            with patch.dict(os.environ, env), patch("urllib.request.urlopen", fake_http), \
                    patch.object(sys, "argv", [str(ENGINE), str(diff), str(root), str(context), "application", str(result)]), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), self.assertRaises(SystemExit):
                runpy.run_path(str(ENGINE), run_name="__main__")
            report = json.loads(result.read_text())
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["skills"]["security-review"]["findings"],
                             [{"rule_id": "SEC-001", "severity": "HIGH", "category": "SECRET_EXPOSURE"}])
            published = output.getvalue() + summary.read_text() + result.read_text()
            self.assertIn("Central Quality Gate: FAIL", summary.read_text())
            for marker in [PATH, *SENTINELS]:
                self.assertNotIn(marker, published)

    def test_individual_cli(self):
        self.run_mocked_cli(False)

    def test_grouped_cli(self):
        self.run_mocked_cli(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
