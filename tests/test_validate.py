from pathlib import Path

from coverage_gate.scanner import scan_rules
from coverage_gate.validate import validate_fixtures

ROOT = Path(__file__).resolve().parents[1]


def test_bundled_fixtures_all_pass():
    rules, errors = scan_rules([str(ROOT / "rules")])
    assert errors == []
    failures, summary = validate_fixtures(str(ROOT / "fixtures"), rules)
    assert failures == []
    assert summary.endswith("(0 failed)")


def test_rule_matches_and_misses_fixture(tmp_path):
    rule = tmp_path / "r.yml"
    rule.write_text(
        "title: Ping\nlogsource:\n    category: process_creation\n"
        "detection:\n    selection:\n        Image|endswith: '\\\\ping.exe'\n"
        "    condition: selection\n"
    )
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "hit.json").write_text(
        '{"rule": "r.yml", "event": {"Image": "C:\\\\Windows\\\\System32\\\\PING.EXE"}, "should_match": true}'
    )
    rules, errors = scan_rules([str(rule)])
    assert errors == []
    failures, summary = validate_fixtures(str(fixtures), rules)
    assert failures == []
    assert "1/1" in summary


def test_wrong_expectation_fails(tmp_path):
    rule = tmp_path / "r.yml"
    rule.write_text(
        "title: Ping\nlogsource:\n    category: process_creation\n"
        "detection:\n    selection:\n        Image|endswith: '\\\\ping.exe'\n"
        "    condition: selection\n"
    )
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "bad.json").write_text(
        '{"rule": "r.yml", "event": {"Image": "C:\\\\Windows\\\\System32\\\\notepad.exe"}, "should_match": true}'
    )
    rules, _ = scan_rules([str(rule)])
    failures, _ = validate_fixtures(str(fixtures), rules)
    assert len(failures) == 1
    assert "expected should_match=True" in failures[0]
