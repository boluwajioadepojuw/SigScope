from coverage_gate.queries import query_pack

ENCODED = """title: Encoded PowerShell
tags:
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\powershell.exe'
        CommandLine|contains:
            - '-EncodedCommand'
            - '-enc '
    condition: selection
"""

UNSUPPORTED = """title: Regex rule
logsource:
    category: process_creation
detection:
    selection:
        Image|re: '.*powershell.*'
    condition: selection
"""


def test_query_pack_renders_spl_and_kql(tmp_path):
    rule = tmp_path / "r.yml"
    rule.write_text(ENCODED)
    pack = query_pack([str(rule)])
    assert "Splunk (SPL)" in pack
    assert "Elastic (KQL)" in pack
    assert "EventCode=1" in pack
    assert "process.executable" in pack
    assert "-EncodedCommand" in pack


def test_unsupported_modifier_is_listed_not_crashed(tmp_path):
    rule = tmp_path / "r.yml"
    rule.write_text(UNSUPPORTED)
    pack = query_pack([str(rule)])
    assert "## Unsupported rules" in pack
    assert "Regex rule" in pack
