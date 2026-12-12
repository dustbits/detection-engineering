"""Tests for the test harness itself, so a passing detection test means something."""

import pytest
import yaml

from tools.sigma_eval import CorrelationRule, SigmaRule, UnsupportedFeature, count_alerts


def rule(detection: str) -> SigmaRule:
    return SigmaRule({"title": "t", "detection": yaml.safe_load(detection)})


def test_plain_value_is_case_insensitive_exact_match():
    r = rule("sel: {OperationName: Add member to role}\ncondition: sel")
    assert r.matches({"OperationName": "add member to ROLE"})
    assert not r.matches({"OperationName": "Add member to role (PIM)"})


def test_cased_modifier():
    r = rule("sel: {Name|cased: Admin}\ncondition: sel")
    assert r.matches({"Name": "Admin"})
    assert not r.matches({"Name": "admin"})


@pytest.mark.parametrize(
    "modifier,value,event,expected",
    [
        ("contains", "secrets", "Certificates and secrets management", True),
        ("startswith", "Update", "Update application", True),
        ("startswith", "application", "Update application", False),
        ("endswith", "/DELETE", "microsoft.aadiam/diagnosticSettings/delete", True),
        ("re", r"^50(126|053)$", "50053", True),
        ("cidr", "203.0.113.0/24", "203.0.113.45", True),
        ("cidr", "203.0.113.0/24", "198.51.100.1", False),
        ("gte", 10, 12, True),
        ("lt", 10, 12, False),
    ],
)
def test_modifiers(modifier, value, event, expected):
    r = SigmaRule({"title": "t", "detection": {"sel": {f"F|{modifier}": value}, "condition": "sel"}})
    assert r.matches({"F": event}) is expected


def test_wildcards():
    r = rule("sel: {F: 'pow*shell?exe'}\ncondition: sel")
    assert r.matches({"F": "powershell.exe"})
    assert not r.matches({"F": "pwsh.exe"})


def test_list_values_are_or_and_all_modifier_is_and():
    any_of = rule("sel: {F|contains: [a, z]}\ncondition: sel")
    all_of = rule("sel: {F|contains|all: [a, z]}\ncondition: sel")
    assert any_of.matches({"F": "abc"})
    assert not all_of.matches({"F": "abc"})
    assert all_of.matches({"F": "abcz"})


def test_nested_field_and_array_values():
    r = rule("sel: {InitiatedBy.user.userPrincipalName|endswith: '@contoso.com'}\ncondition: sel")
    assert r.matches({"InitiatedBy": {"user": {"userPrincipalName": "a@contoso.com"}}})
    arr = rule("sel: {Roles: Global Administrator}\ncondition: sel")
    assert arr.matches({"Roles": ["User", "Global Administrator"]})


def test_null_and_exists():
    null = rule("sel: {F: null}\ncondition: sel")
    exists = rule("sel: {F|exists: true}\ncondition: sel")
    assert null.matches({}) and null.matches({"F": None}) and not null.matches({"F": "x"})
    assert exists.matches({"F": "x"}) and not exists.matches({})


def test_condition_precedence_and_quantifiers():
    r = rule(
        """
        sel_a: {A: 1}
        sel_b: {B: 1}
        filter: {C: 1}
        condition: 1 of sel_* and not filter
        """
    )
    assert r.matches({"A": 1})
    assert r.matches({"B": 1})
    assert not r.matches({"A": 1, "C": 1})
    assert not r.matches({"D": 1})
    every = rule("sel_a: {A: 1}\nsel_b: {B: 1}\ncondition: all of sel_*")
    assert every.matches({"A": 1, "B": 1}) and not every.matches({"A": 1})
    paren = rule("a: {A: 1}\nb: {B: 1}\nc: {C: 1}\ncondition: a and (b or c)")
    assert paren.matches({"A": 1, "C": 1}) and not paren.matches({"B": 1, "C": 1})


def test_list_of_maps_is_or():
    r = rule("sel:\n  - {A: 1}\n  - {B: 1}\ncondition: sel")
    assert r.matches({"B": 1}) and not r.matches({"C": 1})


def test_keywords_search_all_values():
    r = rule("kw: [mimikatz]\ncondition: kw")
    assert r.matches({"CommandLine": "C:\\tools\\Mimikatz.exe sekurlsa"})


def test_unknown_detection_in_condition_is_an_error():
    with pytest.raises(ValueError):
        rule("sel: {A: 1}\ncondition: selection")


def test_unsupported_modifier_fails_loudly():
    r = rule("sel: {F|base64offset|contains: x}\ncondition: sel")
    with pytest.raises(UnsupportedFeature):
        r.matches({"F": "x"})


def _events(ip, users, minutes_apart, start_minute=0):
    return [
        {"TimeGenerated": f"2026-01-01T{(start_minute + i * minutes_apart) // 60:02d}:"
                          f"{(start_minute + i * minutes_apart) % 60:02d}:00Z",
         "IPAddress": ip, "User": f"u{i}", "Result": "fail"}
        for i in range(users)
    ]


def _value_count(threshold=5, timespan="1h"):
    base = rule("sel: {Result: fail}\ncondition: sel")
    return CorrelationRule(
        {"title": "c", "correlation": {
            "type": "value_count", "rules": ["x"], "group-by": ["IPAddress"],
            "timespan": timespan, "condition": {"gte": threshold, "field": "User"}}},
        [base],
    )


def test_value_count_threshold_and_grouping():
    corr = _value_count()
    assert count_alerts(corr, _events("192.0.2.1", 5, 1)) == 1
    assert count_alerts(corr, _events("192.0.2.1", 4, 1)) == 0
    mixed = _events("192.0.2.1", 3, 1) + _events("192.0.2.2", 3, 1)
    assert count_alerts(corr, mixed) == 0


def test_value_count_respects_timespan():
    corr = _value_count()
    assert count_alerts(corr, _events("192.0.2.1", 6, 20)) == 0


def test_value_count_counts_distinct_values_only():
    corr = _value_count()
    same_user = [dict(e, User="u0") for e in _events("192.0.2.1", 10, 1)]
    assert count_alerts(corr, same_user) == 0
