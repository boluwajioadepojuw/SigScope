from coverage_gate.attck import AttackMap
from coverage_gate.gate import evaluate
from coverage_gate.scanner import ScannedRule


def make_rule(tid):
    return ScannedRule(path="r.yml", title="t", category="c", techniques=[tid], summary="s")


def test_covered_count():
    m = AttackMap.build()
    # Each sub-technique also covers its parent: 2 rules -> 4 covered ids.
    rep = evaluate([make_rule("T1059.001"), make_rule("T1053.005")], m)
    assert rep.covered_count == 4
    assert "T1059.001" in rep.covered
    assert "T1059" in rep.covered


def test_ignore_scope():
    m = AttackMap.build()
    rep = evaluate([make_rule("T1059.001")], m, ignore={"T1059"})
    assert rep.covered_count == 0


def test_include_scope():
    m = AttackMap.build()
    rep = evaluate([make_rule("T1059.001"), make_rule("T1033")], m, include={"T1059"})
    # T1059.001 plus its rolled-up parent T1059.
    assert rep.covered_count == 2
    assert "T1033" in rep.skipped


def test_unlinked_id():
    m = AttackMap.build()
    rep = evaluate([make_rule("T9999.999")], m)
    assert rep.unlinked == ["T9999.999"]


def test_unlinked_is_deduplicated():
    m = AttackMap.build()
    rep = evaluate([make_rule("T9999.999"), make_rule("T9999.999")], m)
    assert rep.unlinked == ["T9999.999"]


def test_scoped_total_is_the_gate_denominator():
    m = AttackMap.build()
    rep = evaluate([make_rule("T1059.001")], m)
    assert rep.scoped_total == rep.total_count
    # T1059 and its three sub-techniques in the map.
    scoped = evaluate([make_rule("T1059.001")], m, include={"T1059"})
    assert scoped.scoped_total == 4
    assert scoped.covered_count == 2
