"""A small, dependency-light Sigma evaluator for unit-testing detections.

It runs Sigma rules against JSON events (one event per line in a .jsonl file)
so every rule in this repo can be tested in CI without a SIEM.

Scope, on purpose:
  * Single-event rules: field maps, lists, keywords, and the common value
    modifiers (contains, startswith, endswith, all, re, cidr, exists, cased,
    gt/gte/lt/lte). Others, such as windash or base64offset, are not supported.
  * Conditions: and / or / not, parentheses, "1 of x*", "all of x*", "them".
  * Correlation rules: event_count and value_count with group-by and a
    sliding timespan. temporal / temporal_ordered are not supported.

Anything unsupported raises UnsupportedFeature so a test fails loudly instead
of passing by accident. This is a test harness, not a SIEM: real validation
still happens against live telemetry in a lab workspace.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml


class UnsupportedFeature(Exception):
    """Raised when a rule uses Sigma features this harness does not model."""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def load_rule_documents(path: str | Path) -> list[dict]:
    """Load every YAML document in a rule file (base rules + correlations)."""
    with open(path, encoding="utf-8") as fh:
        return [doc for doc in yaml.safe_load_all(fh) if doc]


def load_events(path: str | Path) -> list[dict]:
    """Load JSON Lines sample telemetry. Blank lines and // comments are skipped."""
    events = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("//"):
                continue
            try:
                events.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return events


# ---------------------------------------------------------------------------
# Value matching
# ---------------------------------------------------------------------------

_SUPPORTED_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "re", "cidr", "exists",
    "cased", "gt", "gte", "lt", "lte", "i", "m", "s",
}


def _sigma_wildcard_to_regex(value: str) -> str:
    """Translate a Sigma string (with * and ? wildcards and \\ escapes) to regex."""
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


def _get_field(event: dict, name: str) -> Any:
    """Look a field up by exact name first, then by dotted path into nested JSON."""
    if name in event:
        return event[name]
    current: Any = event
    for part in name.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


class _Missing:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<missing>"


_MISSING = _Missing()


def _flatten_values(value: Any) -> list[Any]:
    """Arrays in telemetry match if any element matches."""
    if isinstance(value, list):
        return value
    return [value]


def _to_number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _match_single(event_value: Any, rule_value: Any, modifiers: list[str]) -> bool:
    if event_value is _MISSING:
        return rule_value is None
    if rule_value is None:
        return event_value is None or event_value == ""

    if "cidr" in modifiers:
        try:
            return ipaddress.ip_address(str(event_value)) in ipaddress.ip_network(
                str(rule_value), strict=False
            )
        except ValueError:
            return False

    for op in ("gt", "gte", "lt", "lte"):
        if op in modifiers:
            left, right = _to_number(event_value), _to_number(rule_value)
            if left is None or right is None:
                return False
            return {
                "gt": left > right,
                "gte": left >= right,
                "lt": left < right,
                "lte": left <= right,
            }[op]

    if isinstance(event_value, (dict, list)):
        text = json.dumps(event_value)
    elif isinstance(event_value, bool):
        text = str(event_value).lower()
    else:
        text = str(event_value)

    if isinstance(rule_value, bool):
        rule_text = str(rule_value).lower()
    else:
        rule_text = str(rule_value)

    if "re" in modifiers:
        flags = 0
        if "i" in modifiers:
            flags |= re.IGNORECASE
        if "m" in modifiers:
            flags |= re.MULTILINE
        if "s" in modifiers:
            flags |= re.DOTALL
        return re.search(rule_text, text, flags) is not None

    pattern = _sigma_wildcard_to_regex(rule_text)
    if "contains" in modifiers:
        pattern = f".*{pattern}.*"
    elif "startswith" in modifiers:
        pattern = f"{pattern}.*"
    elif "endswith" in modifiers:
        pattern = f".*{pattern}"
    flags = re.DOTALL
    if "cased" not in modifiers:
        flags |= re.IGNORECASE
    return re.fullmatch(pattern, text, flags) is not None


def _match_field(event: dict, field_spec: str, rule_values: Any) -> bool:
    name, *modifiers = field_spec.split("|")
    unknown = set(modifiers) - _SUPPORTED_MODIFIERS
    if unknown:
        raise UnsupportedFeature(f"modifier(s) not supported by test harness: {sorted(unknown)}")

    event_value = _get_field(event, name)

    if "exists" in modifiers:
        wanted = bool(rule_values)
        return (event_value is not _MISSING) == wanted

    values = rule_values if isinstance(rule_values, list) else [rule_values]
    candidates = _flatten_values(event_value) if event_value is not _MISSING else [_MISSING]

    def one(rule_value: Any) -> bool:
        return any(_match_single(c, rule_value, modifiers) for c in candidates)

    if "all" in modifiers:
        return all(one(v) for v in values)
    return any(one(v) for v in values)


def _match_keywords(event: dict, keywords: list[Any]) -> bool:
    """Keyword detections search every string value in the event."""

    def strings(obj: Any) -> Iterable[str]:
        if isinstance(obj, dict):
            for v in obj.values():
                yield from strings(v)
        elif isinstance(obj, list):
            for v in obj:
                yield from strings(v)
        elif obj is not None:
            yield str(obj)

    texts = list(strings(event))
    for kw in keywords:
        pattern = f".*{_sigma_wildcard_to_regex(str(kw))}.*"
        if any(re.fullmatch(pattern, t, re.IGNORECASE | re.DOTALL) for t in texts):
            return True
    return False


def _match_search_identifier(event: dict, definition: Any) -> bool:
    if isinstance(definition, dict):
        return all(_match_field(event, k, v) for k, v in definition.items())
    if isinstance(definition, list):
        if all(isinstance(item, dict) for item in definition):
            return any(_match_search_identifier(event, item) for item in definition)
        return _match_keywords(event, definition)
    raise UnsupportedFeature(f"unsupported detection definition: {definition!r}")


# ---------------------------------------------------------------------------
# Condition parsing (recursive descent: not > and > or)
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(condition: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(condition) if t.strip()]


class _ConditionParser:
    def __init__(self, condition: str, detection_names: list[str]):
        self.tokens = _tokenize(condition)
        self.pos = 0
        self.names = detection_names

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self):
        node = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"unexpected token in condition: {self.peek()!r}")
        return node

    def parse_or(self):
        nodes = [self.parse_and()]
        while self.peek() and self.peek().lower() == "or":
            self.take()
            nodes.append(self.parse_and())
        return ("or", nodes) if len(nodes) > 1 else nodes[0]

    def parse_and(self):
        nodes = [self.parse_not()]
        while self.peek() and self.peek().lower() == "and":
            self.take()
            nodes.append(self.parse_not())
        return ("and", nodes) if len(nodes) > 1 else nodes[0]

    def parse_not(self):
        if self.peek() and self.peek().lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.take() != ")":
                raise ValueError("missing closing parenthesis")
            return node
        nxt = self.peek()
        if nxt and nxt.lower() == "of":
            self.take()
            target = self.take()
            names = self._expand(target)
            if tok == "1" or tok.lower() == "any":
                return ("or", [("id", n) for n in names])
            if tok.lower() == "all":
                return ("and", [("id", n) for n in names])
            raise UnsupportedFeature(f"quantifier {tok!r} not supported")
        if tok not in self.names:
            raise ValueError(f"condition references unknown detection {tok!r}")
        return ("id", tok)

    def _expand(self, target: str) -> list[str]:
        if target == "them":
            names = [n for n in self.names if not n.startswith("_")]
        else:
            rx = re.compile(_sigma_wildcard_to_regex(target))
            names = [n for n in self.names if rx.fullmatch(n)]
        if not names:
            raise ValueError(f"'{target}' matches no detection identifiers")
        return names


def _evaluate(node, results: dict[str, bool]) -> bool:
    kind = node[0]
    if kind == "id":
        return results[node[1]]
    if kind == "not":
        return not _evaluate(node[1], results)
    if kind == "and":
        return all(_evaluate(n, results) for n in node[1])
    if kind == "or":
        return any(_evaluate(n, results) for n in node[1])
    raise AssertionError(kind)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass
class SigmaRule:
    doc: dict
    _parsed: list = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        detection = dict(self.doc.get("detection") or {})
        if not detection:
            raise ValueError(f"rule {self.title!r} has no detection section")
        condition = detection.pop("condition", None)
        if condition is None:
            raise ValueError(f"rule {self.title!r} has no condition")
        if "timeframe" in detection:
            raise UnsupportedFeature("deprecated 'timeframe' aggregation; use a correlation rule")
        self.definitions = detection
        conditions = condition if isinstance(condition, list) else [condition]
        names = list(detection.keys())
        self._parsed = [_ConditionParser(c, names).parse() for c in conditions]

    @property
    def title(self) -> str:
        return self.doc.get("title", "<untitled>")

    @property
    def name(self) -> str | None:
        return self.doc.get("name")

    def matches(self, event: dict) -> bool:
        results = {
            name: _match_search_identifier(event, definition)
            for name, definition in self.definitions.items()
        }
        return any(_evaluate(tree, results) for tree in self._parsed)


@dataclass
class Alert:
    rule: str
    group: dict
    events: list[dict]
    value: float


_TIMESPAN_RE = re.compile(r"^(\d+)([smhdw])$")


def parse_timespan(text: str) -> timedelta:
    m = _TIMESPAN_RE.match(str(text).strip())
    if not m:
        raise ValueError(f"invalid timespan {text!r}")
    qty, unit = int(m.group(1)), m.group(2)
    return {
        "s": timedelta(seconds=qty),
        "m": timedelta(minutes=qty),
        "h": timedelta(hours=qty),
        "d": timedelta(days=qty),
        "w": timedelta(weeks=qty),
    }[unit]


def _parse_time(value: Any) -> datetime:
    text = str(value).replace("Z", "+00:00")
    return datetime.fromisoformat(text)


def _compare(value: float, condition: dict) -> bool:
    ops = {
        "gt": lambda a, b: a > b,
        "gte": lambda a, b: a >= b,
        "lt": lambda a, b: a < b,
        "lte": lambda a, b: a <= b,
        "eq": lambda a, b: a == b,
    }
    checked = False
    for key, fn in ops.items():
        if key in condition:
            checked = True
            if not fn(value, float(condition[key])):
                return False
    if not checked:
        raise ValueError(f"correlation condition has no comparison: {condition!r}")
    return True


@dataclass
class CorrelationRule:
    doc: dict
    base_rules: list[SigmaRule]
    time_field: str = "TimeGenerated"

    def __post_init__(self) -> None:
        corr = self.doc["correlation"]
        self.type = corr["type"]
        if self.type not in ("event_count", "value_count"):
            raise UnsupportedFeature(f"correlation type {self.type!r} not supported by test harness")
        self.group_by = corr.get("group-by") or []
        self.timespan = parse_timespan(corr["timespan"])
        self.condition = dict(corr["condition"])
        self.value_field = self.condition.pop("field", None)
        if self.type == "value_count" and not self.value_field:
            raise ValueError("value_count correlation needs condition.field")

    @property
    def title(self) -> str:
        return self.doc.get("title", "<untitled>")

    def _value(self, window: list[dict]) -> float:
        if self.type == "event_count":
            return float(len(window))
        distinct = {json.dumps(_get_field(e, self.value_field), default=str) for e in window}
        return float(len(distinct))

    def alerts(self, events: list[dict]) -> list[Alert]:
        """Sliding window per group. After an alert fires, the window restarts
        after the last event that triggered it, so one burst = one alert."""
        matched = [e for e in events if any(r.matches(e) for r in self.base_rules)]
        groups: dict[tuple, list[dict]] = {}
        for e in matched:
            key = tuple(json.dumps(_get_field(e, g), default=str) for g in self.group_by)
            groups.setdefault(key, []).append(e)

        out: list[Alert] = []
        for key, group_events in groups.items():
            group_events.sort(key=lambda e: _parse_time(e[self.time_field]))
            start = 0
            for end in range(len(group_events)):
                end_time = _parse_time(group_events[end][self.time_field])
                while end_time - _parse_time(group_events[start][self.time_field]) > self.timespan:
                    start += 1
                window = group_events[start : end + 1]
                value = self._value(window)
                if _compare(value, self.condition):
                    out.append(
                        Alert(
                            rule=self.title,
                            group={g: json.loads(k) for g, k in zip(self.group_by, key)},
                            events=window,
                            value=value,
                        )
                    )
                    start = end + 1
                    if start >= len(group_events):
                        break
        return out


def build_rule(path: str | Path):
    """Return the rule under test for a file.

    A file with a correlation document is tested as that correlation (its
    base rules are resolved by name from the same file). Otherwise the file
    must contain exactly one single-event rule.
    """
    docs = load_rule_documents(path)
    correlations = [d for d in docs if "correlation" in d]
    base_docs = [d for d in docs if "detection" in d]
    if len(correlations) > 1:
        raise UnsupportedFeature("only one correlation per file is supported")
    if correlations:
        corr = correlations[0]
        wanted = corr["correlation"]["rules"]
        by_name = {d.get("name"): d for d in base_docs}
        missing = [n for n in wanted if n not in by_name]
        if missing:
            raise ValueError(f"correlation references rules not in this file: {missing}")
        return CorrelationRule(corr, [SigmaRule(by_name[n]) for n in wanted])
    if len(base_docs) != 1:
        raise ValueError(f"{path}: expected exactly one rule, found {len(base_docs)}")
    return SigmaRule(base_docs[0])


def count_alerts(rule, events: list[dict]) -> int:
    """Number of alerts a rule would raise over a set of events."""
    if isinstance(rule, CorrelationRule):
        return len(rule.alerts(events))
    return sum(1 for e in events if rule.matches(e))
