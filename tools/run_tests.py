"""Replay each detection's sample telemetry and check alert counts.

    python -m tools.run_tests            # all detections
    python -m tools.run_tests password   # only detections whose name contains 'password'
"""

from __future__ import annotations

import sys

from tools.repo import find_detections
from tools.sigma_eval import build_rule, count_alerts, load_events


def run(filter_text: str = "") -> int:
    failures = 0
    total = 0
    for det in find_detections():
        if filter_text and filter_text not in det.name:
            continue
        rule = build_rule(det.rule_file)
        print(f"\n{det.category}/{det.name}")
        for case in det.cases():
            total += 1
            events = load_events(det.path / case["samples"])
            got = count_alerts(rule, events)
            want = case["expect_alerts"]
            ok = got == want
            failures += not ok
            mark = "PASS" if ok else "FAIL"
            gap = "  [known gap]" if case.get("known_gap") else ""
            print(f"  {mark}  {case['name']}: expected {want}, got {got}{gap}")
    print(f"\n{total - failures}/{total} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1] if len(sys.argv) > 1 else ""))
