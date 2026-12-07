"""Starter SPL/KQL queries generated from Sigma detection logic (subset).

This is NOT a Sigma converter: it handles the modifiers used by the bundled
rule set (equals, contains, contains|all, endswith, startswith) and emits
starter queries for Splunk (Sysmon TA field names) and Elastic (ECS/KQL).
Confirm index/sourcetype and field names against your own pipeline.
"""

from __future__ import annotations

import re

import yaml

from .scanner import _pull_techniques, _walk_files

SPLUNK_LOGSOURCE = {
    "process_creation": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1',
    "process_access": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10',
    "file_event": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11',
    "registry_set": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13',
    "registry_event": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=12 OR EventCode=13)',
    "pipe_created": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=17 OR EventCode=18)',
    "network_connection": 'sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3',
    "network": 'sourcetype="suricata"',
}

KQL_LOGSOURCE = {
    "process_creation": 'event.dataset: "windows.sysmon_operational" and event.code: "1"',
    "process_access": 'event.dataset: "windows.sysmon_operational" and event.code: "10"',
    "file_event": 'event.dataset: "windows.sysmon_operational" and event.code: "11"',
    "registry_set": 'event.dataset: "windows.sysmon_operational" and event.code: "13"',
    "registry_event": 'event.dataset: "windows.sysmon_operational" and event.code: ("12" or "13")',
    "pipe_created": 'event.dataset: "windows.sysmon_operational" and event.code: ("17" or "18")',
    "network_connection": 'event.dataset: "windows.sysmon_operational" and event.code: "3"',
    "network": 'event.dataset: "suricata.eve"',
}

SPLUNK_FIELD = {
    "Image": "Image", "CommandLine": "CommandLine", "ParentImage": "ParentImage",
    "ParentCommandLine": "ParentCommandLine", "TargetFilename": "TargetFilename",
    "TargetObject": "TargetObject", "PipeName": "PipeName", "User": "User",
    "SourceImage": "SourceImage", "TargetImage": "TargetImage",
    "DestinationPort": "DestinationPort", "EventType": "EventType",
}

ECS_FIELD = {
    "Image": "process.executable", "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "TargetFilename": "file.path", "TargetObject": "registry.path",
    "User": "user.name", "DestinationPort": "destination.port",
    "EventType": "event.action",
}

_UNSUPPORTED_MODIFIERS = {
    "re", "regex", "cidr", "base64", "windash", "expand", "fieldref",
    "gt", "lt", "gte", "lte", "count", "min", "max", "sum",
}
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _field(name: str, mode: str) -> str:
    mapping = SPLUNK_FIELD if mode == "spl" else ECS_FIELD
    return mapping.get(name, name)


def _unescape(value: str) -> str:
    """Sigma string values escape a backslash as two backslashes."""
    return value.replace("\\\\", "\\")


def _pattern(value: str, modifiers: list[str]) -> str:
    value = _unescape(value)
    if "contains" in modifiers:
        return f"*{value}*"
    if "endswith" in modifiers:
        return f"*{value}"
    if "startswith" in modifiers:
        return f"{value}*"
    return value


def _term(key: str, expected, mode: str):
    field, _, modifier_text = key.partition("|")
    modifiers = [m.lower() for m in modifier_text.split("|") if m]
    if any(modifier in _UNSUPPORTED_MODIFIERS for modifier in modifiers):
        return None
    values = expected if isinstance(expected, list) else [expected]
    terms = []
    for value in values:
        if isinstance(value, str):
            escaped = _pattern(value, modifiers).replace('"', '\\"')
            if mode == "spl":
                terms.append(f'{_field(field, mode)}="{escaped}"')
            else:
                terms.append(f'{_field(field, mode)}: "{escaped}"')
        elif mode == "spl":
            terms.append(f"{_field(field, mode)}={value}")
        else:
            terms.append(f"{_field(field, mode)}: {value}")
    if len(terms) == 1:
        return terms[0]
    if "all" in modifiers:
        joiner = " AND " if mode == "spl" else " and "
    else:
        joiner = " OR " if mode == "spl" else " or "
    return "(" + joiner.join(terms) + ")"


def _selection(selection: dict, mode: str):
    parts = []
    for key, expected in selection.items():
        term = _term(key, expected, mode)
        if term is None:
            return None
        parts.append(term)
    joiner = " AND " if mode == "spl" else " and "
    return joiner.join(parts)


def _condition(condition, rendered: dict, mode: str):
    text = str(condition)
    if "|" in text or re.search(r"\b(of|them|any)\b", text):
        return None
    tokens = set(_IDENT_RE.findall(text))
    if not tokens <= set(rendered) | {"and", "or", "not"}:
        return None
    pattern = "|".join(re.escape(name) for name in sorted(rendered, key=len, reverse=True))
    expr = re.sub(r"\b(" + pattern + r")\b", lambda m: "(" + rendered[m.group(1)] + ")", text)
    if mode == "spl":
        expr = re.sub(r"\band\b", "AND", expr)
        expr = re.sub(r"\bor\b", "OR", expr)
        expr = re.sub(r"\bnot\b", "NOT", expr)
    return expr


def _rule_query(detection: dict, mode: str):
    selections = {key: value for key, value in detection.items() if key != "condition"}
    rendered = {}
    for name, selection in selections.items():
        if not isinstance(selection, dict):
            return None
        query = _selection(selection, mode)
        if query is None:
            return None
        rendered[name] = query
    return _condition(detection.get("condition"), rendered, mode)


def query_pack(paths: list[str]) -> str:
    """Render starter SPL/KQL queries for every rule under paths."""
    header = [
        "# Starter queries",
        "",
        "Generated by SigScope from the bundled Sigma rules. **Starter queries, not a Sigma converter**: they cover the field modifiers this rule set uses (equals, contains, contains|all, endswith, startswith). Confirm the index/sourcetype and field names against your own pipeline before use.",
        "",
        "- Splunk: Sysmon TA field names (Image, CommandLine, ParentImage, TargetObject, ...).",
        "- Elastic: ECS/KQL field names (process.executable, process.command_line, file.path, ...).",
        "",
    ]
    sections: list[str] = []
    skipped: list[str] = []
    for path in _walk_files(paths):
        try:
            with open(path, encoding="utf-8") as fh:
                documents = list(yaml.safe_load_all(fh))
        except (OSError, yaml.YAMLError) as exc:
            skipped.append(f"- {path}: {exc}")
            continue
        for doc in documents:
            if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
                continue
            spl = _rule_query(doc["detection"], "spl")
            kql = _rule_query(doc["detection"], "kql")
            title = str(doc.get("title") or path)
            if spl is None or kql is None:
                skipped.append(f"- {title}: unsupported modifier or condition")
                continue
            logsource = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
            category = str(logsource.get("category") or "")
            spl_prefix = SPLUNK_LOGSOURCE.get(category, "")
            kql_prefix = KQL_LOGSOURCE.get(category, "")
            spl_query = (spl_prefix + " " + spl).strip()
            kql_query = (kql_prefix + " and " + kql).strip() if kql_prefix else kql
            techniques = ", ".join(_pull_techniques(doc)) or "none"
            sections += [
                f"## {title}",
                "",
                f"`{path}` - techniques: {techniques}",
                "",
                "Splunk (SPL):",
                "",
                "```spl",
                spl_query,
                "```",
                "",
                "Elastic (KQL):",
                "",
                "```kql",
                kql_query,
                "```",
                "",
            ]
    tail = ["## Unsupported rules", ""] + (skipped or ["- none"]) + [""]
    return "\n".join(header + sections + tail)