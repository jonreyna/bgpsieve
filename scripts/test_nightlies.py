"""Exercise the scheduled-run release gate with isolated workflow fixtures."""
import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("check-nightlies.py")))["check"]


class Nightlies(unittest.TestCase):
    def test_exact_commit_and_dates(self):
        runs = [dict(event="schedule", run_attempt=1, head_sha="candidate",
                     conclusion="success", created_at=f"2026-12-{day}T03:00:00Z")
                for day in (15, 14, 13)]
        check(runs, "candidate")
        for change in (dict(head_sha="old"), dict(event="workflow_dispatch"),
                       dict(run_attempt=2), dict(conclusion="failure"),
                       dict(created_at="2026-12-13T03:00:00Z")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check([runs[0], runs[1] | change, runs[2]], "candidate")
        with self.assertRaises(ValueError):
            check(runs[1:], "candidate")


if __name__ == "__main__":
    unittest.main()
