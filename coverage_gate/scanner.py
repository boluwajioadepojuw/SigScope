"""Sigma rule scanner.

Walks Sigma YAML files and pulls out the detection-relevant bits the rest of
the tool needs: rule title, logsource category, MITRE technique references
(from tags and from the references list) and a human-readable detection
summary.

One file may hold one rule or several YAML documents (Sigma collections use
"---" separators). Problems are returned, never swallowed: the CLI can warn
about them, or fail on them with --strict.
"""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field

import yaml

# T1059, T1059.001 and the MITRE URL form /techniques/T1059/001/ all identify
# the same technique; URLs use a slash where Sigma uses a dot.
_TECH_RE = re.compile(r"\bT(\d{4})(?:[./](\d{3}))?\b", re.IGNORECASE)
_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


@dataclass
class ScannedRule:
    path: str
    title: str
    category: str
    techniques: list[str] = field(default_factory=list)
    summary: str = ""


def _walk_files(paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(glob.glob(os.path.join(p, "*.yml")) + glob.glob(os.path.join(p, "*.yaml")))
        else:
            out += sorted(glob.glob(p))
    return list(dict.fromkeys(out))


def _pull_techniques(doc: dict) -> list[str]:
    found: list[str] = []
    seen = set()
    for tag in doc.get("tags") or []:
        m = _TAG_RE.match(str(tag))
        if m:
            tid = m.group(1).upper()
            if tid not in seen:
                seen.add(tid)
                found.append(tid)
    for ref in doc.get("references") or []:
        for m in _TECH_RE.finditer(str(ref)):
            tid = "T" + m.group(1)
            if m.group(2):
                tid += "." + m.group(2)
            tid = tid.upper()
            if tid not in seen:
                seen.add(tid)
                found.append(tid)
    return found


def _rule_from_doc(path: str, doc: dict) -> ScannedRule:
    logsource = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
    category = str(logsource.get("category") or logsource.get("product") or "unknown")
    detection = doc.get("detection") if isinstance(doc.get("detection"), dict) else {}
    condition = str(detection.get("condition") or "unknown")
    return ScannedRule(
        path=path,
        title=str(doc.get("title") or os.path.basename(path)),
        category=category,
        techniques=_pull_techniques(doc),
        summary=condition,
    )


def scan_rule_documents(path: str) -> tuple[list[ScannedRule], list[tuple[str, str]]]:
    """Parse every YAML document in one file.

    Returns (rules, errors). A document that is empty, not a mapping, or has
    neither a title nor a detection block is reported as an error instead of
    being counted as a rule.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            documents = list(yaml.safe_load_all(fh))
    except OSError as exc:
        return [], [(path, str(exc))]
    except yaml.YAMLError as exc:
        return [], [(path, str(exc))]
    if not documents:
        return [], [(path, "empty file")]
    rules: list[ScannedRule] = []
    errors: list[tuple[str, str]] = []
    for index, doc in enumerate(documents, start=1):
        where = f"{path}#{index}" if len(documents) > 1 else path
        if doc is None:
            errors.append((where, "empty document"))
        elif not isinstance(doc, dict):
            errors.append((where, f"top level is {type(doc).__name__}, expected a mapping"))
        elif not doc.get("detection") and not doc.get("title"):
            errors.append((where, "no title and no detection, not a Sigma rule"))
        else:
            rules.append(_rule_from_doc(path, doc))
    return rules, errors


def scan_rule_file(path: str) -> ScannedRule:
    """Parse one file and return its first rule (kept for single-rule callers)."""
    rules, errors = scan_rule_documents(path)
    if not rules:
        raise ValueError(errors[0][1] if errors else f"no rules in {path}")
    return rules[0]


def scan_rules(paths: list[str]) -> tuple[list[ScannedRule], list[tuple[str, str]]]:
    """Scan every file under paths.

    Returns (rules, errors): errors is a list of (path, message) for
    documents that could not be parsed. A broken file never hides the good
    ones, and every document in a collection file is scanned.
    """
    rules: list[ScannedRule] = []
    errors: list[tuple[str, str]] = []
    for f in _walk_files(paths):
        file_rules, file_errors = scan_rule_documents(f)
        rules.extend(file_rules)
        errors.extend(file_errors)
    return rules, errors
