"""Rule hygiene checks: a linter, not a detection test.

It verifies the keys Sigma expects, that ids/dates/ATT&CK tags are well
formed, and that the condition only references selections that exist.
It never executes detection logic.
"""

from __future__ import annotations

import fnmatch
import re

import yaml

from .scanner import _walk_files

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_DATE_RE = re.compile(r"^\d{4}[/-]\d{2}[/-]\d{2}$")
_TECH_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_TACTIC_TAGS = {
    "reconnaissance", "resource_development", "initial_access", "execution",
    "persistence", "privilege_escalation", "defense_evasion",
    "credential_access", "discovery", "lateral_movement", "collection",
    "command_and_control", "exfiltration", "impact",
}
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RESERVED = {"and", "or", "not", "of", "all", "them", "any", "count", "by", "near"}


def _condition_problems(condition, selections: list[str]) -> list[str]:
    problems = []
    for token in _TOKEN_RE.findall(str(condition)):
        low = token.lower()
        if low in _RESERVED or token.isdigit():
            continue
        if any(fnmatch.fnmatchcase(name.lower(), low) for name in selections):
            continue
        problems.append(f"condition references unknown selection '{token}'")
    return problems


def check_document(doc) -> list[str]:
    """Return the hygiene problems of one rule document."""
    problems: list[str] = []
    if not isinstance(doc, dict):
        return ["top level is not a mapping"]
    for key in ("title", "logsource", "detection"):
        if not doc.get(key):
            problems.append(f"missing required field '{key}'")
    if doc.get("title") is not None and not isinstance(doc.get("title"), str):
        problems.append("title is not a string")
    logsource = doc.get("logsource")
    if logsource is not None:
        if not isinstance(logsource, dict):
            problems.append("logsource is not a mapping")
        elif not any(logsource.get(k) for k in ("category", "product", "service")):
            problems.append("logsource has no category/product/service")
    detection = doc.get("detection")
    if detection is not None:
        if not isinstance(detection, dict):
            problems.append("detection is not a mapping")
        else:
            selections = [key for key in detection if key != "condition"]
            if not selections:
                problems.append("detection has no selections")
            if not detection.get("condition"):
                problems.append("detection has no condition")
            else:
                problems += _condition_problems(detection["condition"], selections)
    rule_id = doc.get("id")
    if rule_id is not None and not _UUID_RE.match(str(rule_id)):
        problems.append(f"id is not a UUID: {rule_id}")
    date = doc.get("date")
    if date is not None and not _DATE_RE.match(str(date)):
        problems.append(f"date is not YYYY/MM/DD: {date}")
    tags = doc.get("tags") or []
    if not isinstance(tags, list):
        problems.append("tags is not a list")
        tags = []
    for tag in tags:
        text = str(tag)
        if not text.startswith("attack."):
            continue
        name = text[len("attack."):]
        if _TECH_TAG_RE.match(text) or name.lower() in _TACTIC_TAGS:
            continue
        problems.append(f"unknown ATT&CK tag: {text}")
    return problems


def _duplicate_keys(node) -> list[str]:
    """Return duplicate mapping keys in a composed YAML node tree."""
    problems: list[str] = []
    if isinstance(node, yaml.MappingNode):
        seen = set()
        for key_node, value_node in node.value:
            key = getattr(key_node, "value", None)
            if isinstance(key, str):
                if key in seen:
                    problems.append(f"duplicate key '{key}' in a mapping")
                seen.add(key)
            problems += _duplicate_keys(value_node)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            problems += _duplicate_keys(item)
    return problems


def check_paths(paths: list[str]) -> list[tuple[str, str]]:
    """Return (where, message) for every hygiene problem under paths."""
    issues: list[tuple[str, str]] = []
    for path in _walk_files(paths):
        try:
            with open(path, encoding="utf-8") as fh:
                documents = list(yaml.safe_load_all(fh))
        except (OSError, yaml.YAMLError) as exc:
            issues.append((path, str(exc)))
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                nodes = list(yaml.compose_all(fh))
        except (OSError, yaml.YAMLError):
            nodes = []
        for index, doc in enumerate(documents, start=1):
            where = f"{path}#{index}" if len(documents) > 1 else path
            for problem in check_document(doc):
                issues.append((where, problem))
            if index <= len(nodes):
                for problem in _duplicate_keys(nodes[index - 1]):
                    issues.append((where, problem))
    return issues