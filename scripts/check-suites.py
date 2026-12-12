"""Require successful named Go suites with at least one passing case each."""
import json
import sys

required = set(sys.argv[1:])
passed = set()
cases = set()
failed = False
for line in sys.stdin:
    event = json.loads(line)
    if "Output" in event:
        print(event["Output"], end="")
    name, action = event.get("Test", ""), event["Action"]
    if action in ("fail", "skip"):
        failed = True
        print("Unexpected", action, name or event.get("Package"), file=sys.stderr)
    if action == "pass":
        passed.add(name)
        if "/" in name:
            cases.add(name.split("/")[0])

missing = required - (passed & cases)
if missing:
    print("Missing or empty suites:", sorted(missing), file=sys.stderr)
if failed or missing or not required:
    sys.exit(1)
