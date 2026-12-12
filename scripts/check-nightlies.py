"""Read the three newest scheduled runs for a proposed release commit."""
import json
import sys
from datetime import datetime


def check(runs, commit):
    if len(runs) != 3:
        raise ValueError("Expected the last three scheduled nightlies")
    dates = []
    for run in runs:
        if (run["event"] != "schedule" or run["head_sha"] != commit
                or run["conclusion"] != "success" or run["run_attempt"] != 1):
            raise ValueError("Missing successful scheduled run for " + commit)
        dates.append(datetime.fromisoformat(run["created_at"].replace("Z", "+00:00")).date())
    if any((later - earlier).days != 1 for later, earlier in zip(dates, dates[1:])):
        raise ValueError("Expected three consecutive scheduled days")


if __name__ == "__main__":
    evidence = json.load(sys.stdin)["workflow_runs"]
    for item in evidence:
        print(item["html_url"], item["head_sha"], item["conclusion"])
    try:
        check(evidence, sys.argv[1])
    except ValueError as error:
        sys.exit(str(error))
