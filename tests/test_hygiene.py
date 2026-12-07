import yaml

from coverage_gate.hygiene import _duplicate_keys, check_document

GOOD = {
    "title": "Encoded PowerShell",
    "id": "6dc5477f-3b50-4150-bb3a-c3a906fda507",
    "date": "2026/06/10",
    "tags": ["attack.execution", "attack.t1059.001"],
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {"selection": {"Image|endswith": "\\powershell.exe"}, "condition": "selection"},
}


def test_good_rule_has_no_issues():
    assert check_document(GOOD) == []


def test_condition_referencing_missing_selection_is_reported():
    doc = dict(GOOD)
    doc["detection"] = {"selection": {}, "condition": "selection and not filter_missing"}
    problems = check_document(doc)
    assert any("unknown selection 'filter_missing'" in problem for problem in problems)


def test_wildcard_condition_is_accepted():
    doc = dict(GOOD)
    doc["detection"] = {"selection_x": {}, "condition": "selection_x"}
    assert check_document(doc) == []


def test_duplicate_keys_are_reported():
    node = yaml.compose("selection:\n    Image|endswith: 'a'\n    Image|endswith: 'b'\n")
    assert _duplicate_keys(node) == ["duplicate key 'Image|endswith' in a mapping"]


def test_bad_id_date_and_tag_are_reported():
    doc = dict(GOOD)
    doc["id"] = "not-a-uuid"
    doc["date"] = "10/06/2026"
    doc["tags"] = ["attack.t1059.01"]
    problems = check_document(doc)
    assert any("id is not a UUID" in problem for problem in problems)
    assert any("date is not YYYY/MM/DD" in problem for problem in problems)
    assert any("unknown ATT&CK tag" in problem for problem in problems)
