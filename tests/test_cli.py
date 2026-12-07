from coverage_gate.cli import main

RULE = '''title: Test rule
owner: lab
id: 00000000-0000-4000-8000-000000000001
status: experimental
description: Fixture rule
references:
    - https://attack.mitre.org/techniques/T1059/004/
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\cmd.exe'
    condition: selection
level: low
'''


def _write_rule(tmp_path):
    d = tmp_path / 'r'
    d.mkdir()
    p = d / 't.yml'
    p.write_text(RULE)
    return str(p)


def test_min_coverage_pass(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--min-coverage', '1', '--quiet']) == 0


def test_min_coverage_fail_exits_2(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--min-coverage', '99', '--quiet']) == 2


def test_csv_output(tmp_path):
    rule = _write_rule(tmp_path)
    csv_path = tmp_path / 'out.csv'
    rc = main([rule, '--csv', str(csv_path), '--quiet'])
    assert rc == 0
    content = csv_path.read_text()
    assert 'technique_id' in content
    assert 'T1059.004' in content


def test_csv_has_technique_name(tmp_path):
    rule = _write_rule(tmp_path)
    csv_path = tmp_path / 'out2.csv'
    main([rule, '--csv', str(csv_path), '--quiet'])
    assert 'Unix Shell' in csv_path.read_text()


def test_gap_workbook_has_uncovered(tmp_path):
    rule = _write_rule(tmp_path)
    gaps_path = tmp_path / 'gaps.md'
    rc = main([rule, '--gaps', str(gaps_path), '--quiet'])
    assert rc == 0
    content = gaps_path.read_text()
    assert 'coverage workbook' in content
    assert 'no rule yet' in content


def test_gap_workbook_next_actions(tmp_path):
    rule = _write_rule(tmp_path)
    gaps_path = tmp_path / 'gaps2.md'
    main([rule, '--gaps', str(gaps_path), '--quiet'])
    assert 'Next actions' in gaps_path.read_text()


def test_bad_rule_warns_but_passes_without_strict(tmp_path):
    bad = tmp_path / 'bad.yml'
    bad.write_text('{{ not yaml')
    good = _write_rule(tmp_path)
    assert main([str(bad), good, '--quiet']) == 0


def test_bad_rule_fails_with_strict(tmp_path):
    bad = tmp_path / 'bad.yml'
    bad.write_text('{{ not yaml')
    good = _write_rule(tmp_path)
    assert main([str(bad), good, '--strict', '--quiet']) == 1


def test_navigator_output(tmp_path):
    rule = _write_rule(tmp_path)
    layer_path = tmp_path / 'layer.json'
    rc = main([rule, '--navigator', str(layer_path), '--quiet'])
    assert rc == 0
    import json
    layer = json.loads(layer_path.read_text())
    assert layer['domain'] == 'enterprise-attack'
    assert any(t['techniqueID'] == 'T1059.004' for t in layer['techniques'])


def test_min_tactic_coverage_pass(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--include', 'execution', '--min-tactic-coverage', '1', '--quiet']) == 0


def test_comma_separated_include_tokens(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--include', 'execution,T1059.004', '--min-tactic-coverage', '1', '--quiet']) == 0


def test_min_tactic_coverage_fail_exits_2(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--include', 'execution', '--min-tactic-coverage', '90', '--quiet']) == 2


def test_scoped_min_coverage_uses_scoped_denominator(tmp_path):
    # EXECUTION holds 8 techniques; T1059.004 + rolled-up T1059 = 2 -> 25%.
    rule = _write_rule(tmp_path)
    assert main([rule, '--include', 'execution', '--min-coverage', '20', '--quiet']) == 0
    assert main([rule, '--include', 'execution', '--min-coverage', '30', '--quiet']) == 2


def test_scoped_json_denominator(tmp_path):
    rule = _write_rule(tmp_path)
    out = tmp_path / 'scoped.json'
    assert main([rule, '--include', 'execution', '--json', str(out), '--quiet']) == 0
    import json
    data = json.loads(out.read_text())
    assert data['covered_count'] == 2
    assert data['total_techniques'] == 8
    assert data['mapped_techniques'] == 60
    assert data['coverage_pct'] == 25


def test_bad_db_shape_is_a_clean_error(tmp_path, capsys):
    rule = _write_rule(tmp_path)
    db = tmp_path / 'db.json'
    db.write_text('{"T1105": "not-a-dict"}')
    assert main([rule, '--db', str(db), '--quiet']) == 2
    err = capsys.readouterr().err
    assert 'error:' in err
    assert 'Traceback' not in err


def test_missing_db_file_is_a_clean_error(tmp_path):
    rule = _write_rule(tmp_path)
    db = tmp_path / 'nope.json'
    assert main([rule, '--db', str(db), '--quiet']) == 2


def test_unwritable_output_path_exits_2(tmp_path, capsys):
    rule = _write_rule(tmp_path)
    target = tmp_path / 'missing' / 'report.html'
    assert main([rule, '--html', str(target), '--quiet']) == 2
    assert 'error: cannot write' in capsys.readouterr().err


def test_version_matches_pyproject():
    import re
    from pathlib import Path

    import coverage_gate

    pyproject = Path(__file__).resolve().parents[1] / 'pyproject.toml'
    text = pyproject.read_text(encoding='utf-8')
    declared = re.search(r'^version = "([^"]+)"', text, re.MULTILINE).group(1)
    assert declared == coverage_gate.__version__


def test_version_flag(capsys):
    import pytest

    import coverage_gate

    with pytest.raises(SystemExit) as exc:
        main(['--version'])
    assert exc.value.code == 0
    assert coverage_gate.__version__ in capsys.readouterr().out

# ---- new flags (0.9.0) ----

def test_backlog_output(tmp_path):
    rule = _write_rule(tmp_path)
    out = tmp_path / 'backlog.md'
    assert main([rule, '--backlog', str(out), '--quiet']) == 0
    content = out.read_text()
    assert 'Detection backlog' in content
    assert '```yaml' in content
    assert 'P1' in content


def test_queries_output(tmp_path):
    rule = _write_rule(tmp_path)
    out = tmp_path / 'queries.md'
    assert main([rule, '--queries', str(out), '--quiet']) == 0
    content = out.read_text()
    assert 'Splunk (SPL)' in content
    assert 'Elastic (KQL)' in content


def test_check_fails_on_unknown_selection(tmp_path):
    rule = tmp_path / 'bad.yml'
    rule.write_text(
        "title: Broken\\nlogsource:\\n    category: process_creation\\n"
        "detection:\\n    selection:\\n        Image|endswith: 'x'\\n"
        "    condition: selection and not filter_missing\\n"
    )
    assert main([str(rule), '--check', '--quiet']) == 1


def test_check_passes_on_fixture_rule(tmp_path):
    rule = _write_rule(tmp_path)
    assert main([rule, '--check', '--quiet']) == 0


def test_validate_bundled_fixtures():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    assert main([str(root / 'rules'), '--validate', str(root / 'fixtures'), '--quiet']) == 0


def test_baseline_bootstrap_and_regression(tmp_path):
    import json

    rule = _write_rule(tmp_path)
    baseline = tmp_path / 'baseline.json'
    assert main([rule, '--baseline', str(baseline), '--quiet']) == 0
    assert baseline.exists()
    assert main([rule, '--baseline', str(baseline), '--quiet']) == 0
    data = json.loads(baseline.read_text())
    data['coverage_pct'] = 99
    baseline.write_text(json.dumps(data))
    assert main([rule, '--baseline', str(baseline), '--max-drop', '0', '--quiet']) == 2


def test_baseline_bad_json_is_a_clean_error(tmp_path, capsys):
    rule = _write_rule(tmp_path)
    baseline = tmp_path / 'baseline.json'
    baseline.write_text('{not json')
    assert main([rule, '--baseline', str(baseline), '--quiet']) == 2
    err = capsys.readouterr().err
    assert 'error:' in err and 'Traceback' not in err