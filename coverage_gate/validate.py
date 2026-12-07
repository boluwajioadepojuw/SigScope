"""Fixture-based rule validation (subset matcher).

A fixture is a JSON file: '{"rule": "lynx-x.yml", "event": {...}, "should_match": true}'.
The matcher supports the Sigma subset used by the bundled rules: equals,
contains, contains|all, endswith, startswith, plus and/or/not conditions.
It is deliberately small: it proves a rule matches the event it should and
does not match a benign one. It is not a full Sigma engine.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[()]")


def _unescape(value: str) -> str:
    """Sigma string values escape a backslash as two backslashes."""
    return value.replace("\\\\", "\\")


def _field_match(expected, modifiers: list[str], actual) -> bool:
    haystack = str(actual).lower()
    needle = _unescape(str(expected)).lower()
    if "contains" in modifiers:
        return needle in haystack
    if "endswith" in modifiers:
        return haystack.endswith(needle)
    if "startswith" in modifiers:
        return haystack.startswith(needle)
    return haystack == needle


def _selection_matches(selection: dict, event: dict) -> bool:
    for key, expected in selection.items():
        field, _, modifier_text = key.partition("|")
        modifiers = [m.lower() for m in modifier_text.split("|") if m]
        if field not in event:
            return False
        values = expected if isinstance(expected, list) else [expected]
        results = [_field_match(value, modifiers, event[field]) for value in values]
        if "all" in modifiers:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


def _condition_matches(condition, selections: dict, event: dict) -> bool:
    tokens = _IDENT_RE.findall(str(condition))
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        token = tokens[position]
        position += 1
        return token

    def parse_not():
        token = peek()
        if token == "not":
            take()
            return ("not", parse_not())
        if token == "(":
            take()
            node = parse_or()
            if peek() != ")":
                raise ValueError("unbalanced parentheses")
            take()
            return node
        if token is None or token in {"and", "or", ")"}:
            raise ValueError("unexpected token")
        take()
        if token not in selections:
            raise ValueError(f"unknown selection '{token}'")
        return ("sel", token)

    def parse_and():
        node = parse_not()
        while peek() == "and":
            take()
            node = ("and", node, parse_not())
        return node

    def parse_or():
        node = parse_and()
        while peek() == "or":
            take()
            node = ("or", node, parse_and())
        return node

    def evaluate(node) -> bool:
        if node[0] == "sel":
            return _selection_matches(selections[node[1]], event)
        if node[0] == "not":
            return not evaluate(node[1])
        if node[0] == "and":
            return evaluate(node[1]) and evaluate(node[2])
        return evaluate(node[1]) or evaluate(node[2])

    tree = parse_or()
    if peek() is not None:
        raise ValueError("trailing tokens in condition")
    return evaluate(tree)


def _detection_of(rule_path: str):
    with open(rule_path, encoding="utf-8") as fh:
        documents = list(yaml.safe_load_all(fh))
    for doc in documents:
        if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
            return doc["detection"]
    return None


def validate_fixtures(fixtures_dir: str, rules) -> tuple[list[str], str]:
    """Return (failures, summary) for every fixture in fixtures_dir."""
    rules_by_name = {Path(rule.path).name: rule.path for rule in rules}
    fixtures = sorted(Path(fixtures_dir).glob("*.json"))
    failures: list[str] = []
    passed = 0
    for fixture_path in fixtures:
        try:
            fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            failures.append(f"{fixture_path.name}: cannot read fixture: {exc}")
            continue
        rule_name = fixture.get("rule")
        event = fixture.get("event")
        expected = bool(fixture.get("should_match", True))
        if not rule_name or not isinstance(event, dict):
            failures.append(f"{fixture_path.name}: fixture needs a rule and an event")
            continue
        rule_path = rules_by_name.get(str(rule_name))
        if rule_path is None:
            failures.append(f"{fixture_path.name}: rule not found: {rule_name}")
            continue
        try:
            detection = _detection_of(rule_path)
        except (OSError, yaml.YAMLError) as exc:
            failures.append(f"{fixture_path.name}: cannot read rule: {exc}")
            continue
        if detection is None:
            failures.append(f"{fixture_path.name}: rule has no detection block")
            continue
        selections = {key: value for key, value in detection.items() if key != "condition"}
        try:
            matched = _condition_matches(detection.get("condition"), selections, event)
        except (ValueError, TypeError) as exc:
            failures.append(f"{fixture_path.name}: unsupported condition ({exc})")
            continue
        if matched == expected:
            passed += 1
        else:
            failures.append(f"{fixture_path.name}: expected should_match={expected}, matcher returned {matched}")
    summary = f"Fixture validation: {passed}/{len(fixtures)} fixtures passed ({len(failures)} failed)"
    return failures, summary