"""Every detection's test cases, run as pytest tests so CI shows each one."""

import pytest

from tools.repo import find_detections
from tools.sigma_eval import build_rule, count_alerts, load_events
from tools.validate import check_detection

DETECTIONS = find_detections()
CASES = [
    pytest.param(det, case, id=f"{det.name}::{case['name']}")
    for det in DETECTIONS
    for case in det.cases()
]


@pytest.mark.parametrize("det,case", CASES)
def test_case(det, case):
    rule = build_rule(det.rule_file)
    events = load_events(det.path / case["samples"])
    assert events, f"{case['samples']} has no events"
    got = count_alerts(rule, events)
    assert got == case["expect_alerts"], (
        f"{det.name}: '{case['name']}' expected {case['expect_alerts']} alerts, got {got}"
    )


@pytest.mark.parametrize("det", DETECTIONS, ids=[d.name for d in DETECTIONS])
def test_detection_is_complete(det):
    assert check_detection(det) == []
