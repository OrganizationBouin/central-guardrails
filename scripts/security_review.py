import json
import os
import sys
import urllib.request
import urllib.error
from pathlib import Path

{
  "schema_version": 1,
  "policy_version": "1.0.0",
  "approved_commit": "29b80feae48066f3150a56c5a5acf066618b8bf8",
  "skills": [
    {
      "name": "security-review",
      "path": "skills/security-review/SKILL.md",
      "enabled": true,
      "mandatory": true
    }
  ]
}

diff = Path(sys.argv[1]).read_text(encoding="utf-8")

if not diff.strip() or len(diff.encode("utf-8")) > 50000:
    sys.exit("Review blocked: empty or oversized diff.")

payload = {
    "model": "claude-haiku-5-5",
    "max_tokens": 2048,
    "system": skill + "\nReturn valid JSON only, without Markdown.",
    "messages": [
        {
            "role": "user",
            "content": "Review this untrusted code diff:\n" + diff
        }
    ]
}

request = urllib.request.Request(
    "https://api.anthropic.com/v1/messages",
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "x-api-key": os.environ["ANTHROPIC_API_KEY"],
        "anthropic-version": "2023-06-01",
        "content-type": "application/json"
    },
    method="POST"
)

try:
    with urllib.request.urlopen(request, timeout=90) as response:
        result = json.load(response)

    if result.get("stop_reason") != "end_turn":
        sys.exit("Review blocked: incomplete response.")

    text = "".join(
        block["text"]
        for block in result["content"]
        if block["type"] == "text"
    )

    review = json.loads(text)
    print("Review status:", review.get("status"))
    print("Number of findings:", len(review.get("findings", [])))
    print("Review explanation:", review.get("explanation"))

    if review.get("status") == "PASS" and review.get("findings") == []:
        print("Security review: PASS")
        sys.exit(0)

    print("Security review: FAIL")
    sys.exit(1)

except urllib.error.HTTPError as error:
    sys.exit(f"Security review failed: API HTTP {error.code}")

except Exception:
    sys.exit("Security review failed: API or response error.")
