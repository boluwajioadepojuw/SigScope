# Detection coverage workbook

Covered 45 of 60 techniques.

## Gaps

| Technique | Name | Tactic | Note |
| --- | --- | --- | --- |
| T1059.003 | Windows Command Shell | EXECUTION | no rule yet |
| T1059.004 | Unix Shell | EXECUTION | no rule yet |
| T1106 | Native API | EXECUTION | no rule yet |
| T1204 | User Execution | EXECUTION | no rule yet |
| T1204.002 | Malicious File | EXECUTION | no rule yet |
| T1078 | Valid Accounts | PERSISTENCE | no rule yet |
| T1218.003 | CMSTP | DEFENSE_EVASION | no rule yet |
| T1135 | Network Share Discovery | DISCOVERY | no rule yet |
| T1021.002 | SMB/Windows Admin Shares | LATERAL_MOVEMENT | no rule yet |
| T1571 | Non-Standard Port | COMMAND_AND_CONTROL | no rule yet |
| T1041 | Exfiltration Over C2 Channel | EXFILTRATION | no rule yet |
| T1595 | Active Scanning | RECONNAISSANCE | no rule yet |
| T1583 | Acquire Infrastructure | RESOURCE_DEVELOPMENT | no rule yet |
| T1485 | Data Destruction | IMPACT | no rule yet |
| T1498 | Network Denial of Service | IMPACT | no rule yet |

## Next actions

- Write a rule that catches windows command shell (tactic: execution).
- Write a rule that catches unix shell (tactic: execution).
- Write a rule that catches native api (tactic: execution).
- Write a rule that catches user execution (tactic: execution).
- Write a rule that catches malicious file (tactic: execution).
- Write a rule that catches valid accounts (tactic: persistence).
- Write a rule that catches cmstp (tactic: defense_evasion).
- Write a rule that catches network share discovery (tactic: discovery).
- Write a rule that catches smb/windows admin shares (tactic: lateral_movement).
- Write a rule that catches non-standard port (tactic: command_and_control).
- Write a rule that catches exfiltration over c2 channel (tactic: exfiltration).
- Write a rule that catches active scanning (tactic: reconnaissance).
- Write a rule that catches acquire infrastructure (tactic: resource_development).
- Write a rule that catches data destruction (tactic: impact).
- Write a rule that catches network denial of service (tactic: impact).
