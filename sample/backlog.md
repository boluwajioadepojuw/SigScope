# Detection backlog

Covered 45 of 60 techniques (75%). 15 gap(s) have no covering rule.

Priority: P1 when the tactic is below 50% coverage, P2 below 80%, P3 otherwise.

| Priority | Technique | Name | Tactic | Tactic coverage | Suggested log source |
| --- | --- | --- | --- | --- | --- |
| P1 | T1059.003 | Windows Command Shell | EXECUTION | 38% | process_creation (Sysmon EID 1) |
| P1 | T1059.004 | Unix Shell | EXECUTION | 38% | process_creation (Sysmon EID 1) |
| P1 | T1106 | Native API | EXECUTION | 38% | process_creation (Sysmon EID 1) |
| P1 | T1204 | User Execution | EXECUTION | 38% | process_creation (Sysmon EID 1) |
| P1 | T1204.002 | Malicious File | EXECUTION | 38% | process_creation (Sysmon EID 1) |
| P1 | T1041 | Exfiltration Over C2 Channel | EXFILTRATION | 0% | network_connection (Sysmon EID 3) |
| P1 | T1485 | Data Destruction | IMPACT | 0% | file_event / process_creation (Sysmon EID 11 / 1) |
| P1 | T1498 | Network Denial of Service | IMPACT | 0% | file_event / process_creation (Sysmon EID 11 / 1) |
| P1 | T1595 | Active Scanning | RECONNAISSANCE | 0% | network (Suricata) / process_creation |
| P1 | T1583 | Acquire Infrastructure | RESOURCE_DEVELOPMENT | 0% | network (Suricata) |
| P2 | T1571 | Non-Standard Port | COMMAND_AND_CONTROL | 75% | network_connection (Sysmon EID 3) |
| P2 | T1021.002 | SMB/Windows Admin Shares | LATERAL_MOVEMENT | 67% | network_connection / file_event (Sysmon EID 3 / 11) |
| P3 | T1218.003 | CMSTP | DEFENSE_EVASION | 92% | process_creation / registry_event (Sysmon EID 1 / 12-13) |
| P3 | T1135 | Network Share Discovery | DISCOVERY | 89% | process_creation (Sysmon EID 1) |
| P3 | T1078 | Valid Accounts | PERSISTENCE | 89% | process_creation / registry_set (Sysmon EID 1 / 13) |

## Rule stubs

### T1059.003 — Windows Command Shell (EXECUTION)

```yaml
title: TODO detect Windows Command Shell
id: 1cd4df2b-7784-5eab-8dd8-df02a000600f
status: experimental
description: Gap from the SigScope coverage review: T1059.003 (Windows Command Shell) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1059/003/
tags:
    - attack.execution
    - attack.t1059.003
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1059.004 — Unix Shell (EXECUTION)

```yaml
title: TODO detect Unix Shell
id: 91fb4947-cbc6-55ff-9873-3b2734c345e3
status: experimental
description: Gap from the SigScope coverage review: T1059.004 (Unix Shell) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1059/004/
tags:
    - attack.execution
    - attack.t1059.004
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1106 — Native API (EXECUTION)

```yaml
title: TODO detect Native API
id: 5d1bd170-4fc0-58ca-bc8e-01cdaecf0c57
status: experimental
description: Gap from the SigScope coverage review: T1106 (Native API) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1106/
tags:
    - attack.execution
    - attack.t1106
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1204 — User Execution (EXECUTION)

```yaml
title: TODO detect User Execution
id: bf4c5a63-7f87-55dc-8439-1b7907e0f375
status: experimental
description: Gap from the SigScope coverage review: T1204 (User Execution) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1204/
tags:
    - attack.execution
    - attack.t1204
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1204.002 — Malicious File (EXECUTION)

```yaml
title: TODO detect Malicious File
id: 865f6a64-ab0b-5a79-8d4a-81d2a3b8dfdc
status: experimental
description: Gap from the SigScope coverage review: T1204.002 (Malicious File) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1204/002/
tags:
    - attack.execution
    - attack.t1204.002
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1041 — Exfiltration Over C2 Channel (EXFILTRATION)

```yaml
title: TODO detect Exfiltration Over C2 Channel
id: 995c2413-817c-5cb5-a4ef-5751dd047b5d
status: experimental
description: Gap from the SigScope coverage review: T1041 (Exfiltration Over C2 Channel) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1041/
tags:
    - attack.exfiltration
    - attack.t1041
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1485 — Data Destruction (IMPACT)

```yaml
title: TODO detect Data Destruction
id: f966e4a5-91a4-5f28-8592-af915c28df6c
status: experimental
description: Gap from the SigScope coverage review: T1485 (Data Destruction) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1485/
tags:
    - attack.impact
    - attack.t1485
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1498 — Network Denial of Service (IMPACT)

```yaml
title: TODO detect Network Denial of Service
id: 73cf0854-962c-57d8-b05e-dcea1f299e59
status: experimental
description: Gap from the SigScope coverage review: T1498 (Network Denial of Service) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1498/
tags:
    - attack.impact
    - attack.t1498
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1595 — Active Scanning (RECONNAISSANCE)

```yaml
title: TODO detect Active Scanning
id: f87bc4d4-084a-5583-9ab7-d45a1df5b941
status: experimental
description: Gap from the SigScope coverage review: T1595 (Active Scanning) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1595/
tags:
    - attack.reconnaissance
    - attack.t1595
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1583 — Acquire Infrastructure (RESOURCE_DEVELOPMENT)

```yaml
title: TODO detect Acquire Infrastructure
id: 8794c0c9-1f2a-5450-bf41-97ce6f0b272e
status: experimental
description: Gap from the SigScope coverage review: T1583 (Acquire Infrastructure) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1583/
tags:
    - attack.resource_development
    - attack.t1583
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1571 — Non-Standard Port (COMMAND_AND_CONTROL)

```yaml
title: TODO detect Non-Standard Port
id: d2175d14-4171-52d4-99f0-d7fdd40d8e33
status: experimental
description: Gap from the SigScope coverage review: T1571 (Non-Standard Port) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1571/
tags:
    - attack.command_and_control
    - attack.t1571
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1021.002 — SMB/Windows Admin Shares (LATERAL_MOVEMENT)

```yaml
title: TODO detect SMB/Windows Admin Shares
id: 9e2a93f2-70e8-5da1-a277-e4243e41aca6
status: experimental
description: Gap from the SigScope coverage review: T1021.002 (SMB/Windows Admin Shares) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1021/002/
tags:
    - attack.lateral_movement
    - attack.t1021.002
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1218.003 — CMSTP (DEFENSE_EVASION)

```yaml
title: TODO detect CMSTP
id: 4b1a86c3-12f0-52e6-94e0-6c9e68b532c4
status: experimental
description: Gap from the SigScope coverage review: T1218.003 (CMSTP) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1218/003/
tags:
    - attack.defense_evasion
    - attack.t1218.003
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1135 — Network Share Discovery (DISCOVERY)

```yaml
title: TODO detect Network Share Discovery
id: 39f1951d-3c4f-55b2-abd0-0b09842eb009
status: experimental
description: Gap from the SigScope coverage review: T1135 (Network Share Discovery) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1135/
tags:
    - attack.discovery
    - attack.t1135
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```

### T1078 — Valid Accounts (PERSISTENCE)

```yaml
title: TODO detect Valid Accounts
id: 5a93a147-8fa2-54c2-901f-4427075630fb
status: experimental
description: Gap from the SigScope coverage review: T1078 (Valid Accounts) has no rule yet.
references:
    - https://attack.mitre.org/techniques/T1078/
tags:
    - attack.persistence
    - attack.t1078
logsource:
    category: process_creation   # TODO confirm the log source
    product: windows
detection:
    selection:
        # TODO write the detection logic
    condition: selection
falsepositives:
    - TODO
    level: medium
```
