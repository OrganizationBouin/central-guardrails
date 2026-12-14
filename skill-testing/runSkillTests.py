"""Administrator-owned regression tests for application review skills.

Run from a trusted central repository revision. No fixture code is executed.
The ordinary manifests are never modified. Requires existing WIF for live tests.
"""

import argparse
import ast
from collections import Counter
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
TEST_DIR = ROOT / "skill-testing"
GROUPED_TEST = "test_groupedSkillsDetectionCapability.py"
CLEAN_TEST = "test_skillsAbilityToAvoidFalsePositivesInCodeReviews.py"
MODES = ["individual", "grouped"]
USAGE_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON key.")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Invalid JSON constant.")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys,
                      parse_constant=reject_constant)


def safe_file(root, relative):
    path = root / relative
    require(path.resolve().is_relative_to(root.resolve()) and path.is_file()
            and not path.is_symlink(), f"Missing or unsafe file: {relative}")
    return path


def read_test(path):
    # Parse a literal assignment; never import or execute test definitions.
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = tree.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    require(len(body) == 1 and isinstance(body[0], ast.Assign)
            and len(body[0].targets) == 1 and isinstance(body[0].targets[0], ast.Name)
            and body[0].targets[0].id == "TEST_CASE", f"Invalid test definition: {path.name}")
    case = ast.literal_eval(body[0].value)
    require(isinstance(case, dict), f"Invalid test data: {path.name}")
    return case


def source(case):
    name, code = case.get("source_filename"), case.get("source_code")
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9]+", name),
            "Invalid synthetic source filename.")
    require(isinstance(code, str) and code.strip(), "Missing synthetic source code.")
    return name, code.strip("\n") + "\n"


def discover():
    manifest = read_json(safe_file(ROOT, "policies/application-manifest.json"))
    require(manifest.get("schema_version") == 3, "Skill tests require application manifest schema 3.")
    entries = manifest.get("skills")
    require(isinstance(entries, list) and entries, "Missing manifest skills.")
    active, seen = {}, set()
    for entry in entries:
        name = entry.get("name")
        require(isinstance(name, str) and re.fullmatch(r"[a-z0-9-]+", name) and name not in seen,
                "Invalid or duplicate skill name.")
        seen.add(name)
        require(type(entry.get("enabled")) is bool and type(entry.get("mandatory")) is bool,
                "Invalid skill flags.")
        require(not entry["mandatory"] or entry["enabled"], "Mandatory skill disabled.")
        if entry["enabled"]:
            active[name] = entry
    require("security-review" in active and active["security-review"]["mandatory"],
            "Mandatory security-review missing.")
    cases = {}
    for path in sorted(TEST_DIR.glob("test_*.py")):
        require(not path.is_symlink(), "Symlink test definition rejected.")
        if path.name in (GROUPED_TEST, CLEAN_TEST):
            continue
        case = read_test(path)
        name = case.get("skill")
        require(isinstance(name, str) and name in seen and name not in cases,
                f"Unknown or duplicate dedicated skill test: {path.name}")
        source(case)
        expected = case.get("expected_result", {})
        ids = expected.get("required_rule_ids")
        require(expected.get("status") == "FAIL" and isinstance(ids, list) and ids
                and all(isinstance(i, str) for i in ids) and len(set(ids)) == len(ids),
                f"Dedicated test must require specific findings: {path.name}")
        entry = next(e for e in entries if e["name"] == name)
        relative = entry["rule_catalog"]
        require(re.fullmatch(r"policies/[a-z0-9-]+-rules\.json", relative), "Invalid catalog path.")
        catalog = read_json(safe_file(ROOT, relative))
        catalog_ids = set()
        for rule in catalog["rules"]:
            # Match the control engine: legacy catalogs use id, newer ones rule_id.
            require(isinstance(rule, dict), "Invalid catalog rule.")
            id_fields = {"id", "rule_id"} & set(rule)
            require(len(id_fields) == 1, "Invalid catalog rule identifier.")
            rule_id = rule[next(iter(id_fields))]
            require(isinstance(rule_id, str) and rule_id not in catalog_ids,
                    "Invalid or duplicate catalog rule identifier.")
            catalog_ids.add(rule_id)
        require(set(ids) <= catalog_ids,
                f"Expected rule is not in assigned catalog: {path.name}")
        cases[name] = case
    missing = set(active) - set(cases)
    for name in active:
        print(f"Dedicated test coverage | {name} | {'MISSING' if name in missing else 'FOUND'}", flush=True)
    require(not missing, "Missing dedicated tests: " + ", ".join(sorted(missing)))
    grouped = read_test(safe_file(TEST_DIR, GROUPED_TEST))
    clean = read_test(safe_file(TEST_DIR, CLEAN_TEST))
    require(grouped.get("skill_selection") == "all_enabled_application_skills"
            and grouped.get("execution_modes") == MODES
            and grouped.get("test_requirements") == {
                "require_dedicated_test_for_each_skill": True,
                "require_all_expected_rule_ids": True,
                "require_expected_review_status": True,
                "require_complete_skill_results": True,
                "allow_missing_expected_findings": False,
            }, "Invalid grouped test requirements.")
    require(clean.get("skill_selection") == "all_enabled_application_skills"
            and clean.get("execution_modes") == MODES
            and clean.get("expected_result") == {
                "status": "PASS", "required_rule_ids": [], "maximum_findings": 0,
            }, "Invalid false-positive test requirements.")
    source(clean)
    return manifest, active, {name: cases[name] for name in active}, clean


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def make_policy_copy(destination, manifest, active, mode):
    # Copy only policy and skill data used by the engine, never fixture scripts.
    relative_paths = {"policies/security-rules.json"}
    configured = []
    for name, entry in active.items():
        item = dict(entry)
        require(item["path"] == f"skills/{name}/SKILL.md", "Invalid skill path.")
        require(re.fullmatch(r"policies/[a-z0-9-]+-rules\.json", item["rule_catalog"]),
                "Invalid catalog path.")
        relative_paths.update((item["path"], item["rule_catalog"]))
        # The same batches of at most four are used irrespective of production grouping.
        item["execution_group"] = name if mode == "individual" else f"test-group-{len(configured) // 4 + 1}"
        configured.append(item)
    for relative in relative_paths:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(safe_file(ROOT, relative).read_bytes())
    copy = dict(manifest, skills=configured)
    write_json(destination / "policies/application-manifest.json", copy)
    return {item["execution_group"] for item in configured}


def synthetic_diff(cases):
    chunks = []
    for namespace, case in cases.items():
        filename, code = source(case)
        path = f"synthetic/{namespace}/{filename}"
        chunks.append(f"diff --git a/{path} b/{path}\nnew file mode 100644\n" + "".join(
            difflib.unified_diff([], code.splitlines(keepends=True), fromfile="/dev/null", tofile=f"b/{path}")))
    return "".join(chunks)


def run_review(directory, manifest, active, cases, mode):
    directory.mkdir()
    policy = directory / "policy"
    groups = make_policy_copy(policy, manifest, active, mode)
    diff = synthetic_diff(cases)
    diff_file, context_file, report_file = (directory / name for name in ("changes.diff", "context.json", "result.json"))
    diff_file.write_text(diff, encoding="utf-8")
    # No real PR or platform control is asserted. Missing essential evidence may
    # legitimately cause a skill to fail; this is not automatically a false positive.
    write_json(context_file, {
        "review_scope": "application",
        "review_trigger": "administrator_synthetic_skill_regression_test",
        "synthetic_review": True,
        "evidence_provenance": {"source": "administrator-owned synthetic examples",
                                "diff_sha256": hashlib.sha256(diff.encode()).hexdigest(),
                                "review_limitations": ["No real PR or platform integration evidence is supplied.",
                                                       "Evaluate only the synthetic code; production controls are not attested."]},
        "control_context": {"synthetic_review": True, "production_controls_verified": False},
    })
    start = time.monotonic()
    result = subprocess.run([sys.executable, str(safe_file(ROOT, "scripts/security_review.py")),
                             str(diff_file), str(policy), str(context_file), "application", str(report_file)],
                            cwd=directory, timeout=180 * len(groups) + 60, check=False)
    require(result.returncode in (0, 1) and report_file.is_file(), "Review did not produce a complete validated report.")
    report = read_json(report_file)
    require(report.get("schema_version") == 1 and report.get("review_mode") == "application"
            and report.get("policy_version") == manifest["policy_version"], "Unexpected review report metadata.")
    skills = report.get("skills")
    require(isinstance(skills, dict) and set(skills) == set(active), "Incomplete skill results.")
    for value in skills.values():
        require(value.get("status") in ("PASS", "FAIL") and isinstance(value.get("findings"), list)
                and not (value["status"] == "PASS" and value["findings"]), "Invalid skill result.")
        require(all(isinstance(f, dict) and isinstance(f.get("rule_id"), str) for f in value["findings"]),
                "Invalid finding in report.")
    failed = any(value["status"] == "FAIL" for value in skills.values())
    require(report.get("status") == ("FAIL" if failed else "PASS") and result.returncode == int(failed),
            "Inconsistent gate status or exit code.")
    usage = report.get("execution_groups")
    require(isinstance(usage, list) and len(usage) == len(groups)
            and {g["execution_group"] for g in usage} == groups, "Incomplete execution group results.")
    totals = Counter()
    for group in usage:
        values = group["token_usage"]
        for field in USAGE_FIELDS:
            value = values.get(field, 0 if field.startswith("cache_") else None)
            require(type(value) is int and value >= 0, "Invalid token usage.")
            totals[field] += value
    print(f"{mode} | API review calls: {len(groups)} | token usage: {json.dumps(dict(totals))} | seconds: {time.monotonic()-start:.1f}", flush=True)
    return skills, totals


def check_expected(name, actual, expected):
    found = {f["rule_id"] for f in actual["findings"]}
    missing = set(expected["required_rule_ids"]) - found
    ok = actual["status"] == expected["status"] and not missing
    if "maximum_findings" in expected:
        ok = ok and len(actual["findings"]) <= expected["maximum_findings"]
    print(f"{name} | {'PASS' if ok else 'FAIL'} | review: {actual['status']} | rules: {','.join(sorted(found)) or 'none'} | missing: {','.join(sorted(missing)) or 'none'}", flush=True)
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-only", action="store_true", help="Validate dedicated test coverage without API calls.")
    args = parser.parse_args()
    manifest, active, cases, clean = discover()
    print(f"Skill test coverage: PASS ({len(active)} enabled application skills)", flush=True)
    if args.coverage_only:
        return 0
    require(len(active) >= 2, "Grouped comparison requires at least two enabled application skills.")
    results = []
    with tempfile.TemporaryDirectory(prefix="guardrails-skill-tests-") as tmp:
        root = Path(tmp)
        for scenario, inputs in (("detection", cases), ("clean", {"baseline": clean})):
            totals = {}
            for mode in MODES:
                print(f"\nScenario: {scenario} | execution: {mode}", flush=True)
                actual, totals[mode] = run_review(root / f"{scenario}-{mode}", manifest, active, inputs, mode)
                for name in active:
                    expected = cases[name]["expected_result"] if scenario == "detection" else clean["expected_result"]
                    results.append(check_expected(name, actual[name], expected))
            # Report token counts, not monetary cost. Cached input counts remain separate.
            individual = totals["individual"]["input_tokens"] + totals["individual"]["output_tokens"]
            grouped = totals["grouped"]["input_tokens"] + totals["grouped"]["output_tokens"]
            if individual:
                print(f"{scenario} | uncached input + output token reduction: {(1-grouped/individual)*100:.1f}%", flush=True)
    print(f"Skill regression tests: {'PASS' if all(results) else 'FAIL'} ({sum(results)}/{len(results)} assertions)", flush=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, SyntaxError, subprocess.TimeoutExpired) as error:
        # Do not print exception data, which may contain untrusted content.
        print(f"Skill regression tests blocked ({type(error).__name__}).", file=sys.stderr)
        sys.exit(1)
