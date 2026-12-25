<!-- Written by `python -m lab coverage`. Edit lab/coverage.py instead. -->
# ATT&CK coverage

9 finished rules touch 9 of the 656 techniques and sub-techniques in ATT&CK Enterprise v16.1, the version that Sentinel rule files support.

| Technique | Tactics in the rule | Rule | Status |
|---|---|---|---|
| T1003.001 LSASS Memory | CredentialAccess | [lsass_dump](../detections/credential_access/lsass_dump.yaml) | tested |
| T1059.001 PowerShell | Execution | [encoded_powershell](../detections/execution/encoded_powershell.yaml) | not finished |
| T1070.001 Clear Windows Event Logs | DefenseEvasion | [security_log_cleared](../detections/defense_evasion/security_log_cleared.yaml) | tested |
| T1078.004 Cloud Accounts | InitialAccess | [impossible_travel](../detections/initial_access/impossible_travel.yaml) | tested |
| T1078.004 Cloud Accounts | InitialAccess | [legacy_auth_signin](../detections/initial_access/legacy_auth_signin.yaml) | tested |
| T1098.003 Additional Cloud Roles | PrivilegeEscalation, Persistence | [privileged_role_assignment](../detections/privilege_escalation/privileged_role_assignment.yaml) | tested |
| T1110.001 Password Guessing | CredentialAccess | [brute_force_success](../detections/credential_access/brute_force_success.yaml) | tested |
| T1110.003 Password Spraying | CredentialAccess | [password_spray](../detections/credential_access/password_spray.yaml) | not finished |
| T1114.003 Email Forwarding Rule | Collection | [external_inbox_forwarding](../detections/collection/external_inbox_forwarding.yaml) | not finished |
| T1136.001 Local Account | Persistence | [new_local_admin](../detections/persistence/new_local_admin.yaml) | tested |
| T1098.007 Additional Local or Domain Groups | Persistence, PrivilegeEscalation | [new_local_admin](../detections/persistence/new_local_admin.yaml) | tested |
| T1528 Steal Application Access Token | CredentialAccess | [oauth_app_consent](../detections/credential_access/oauth_app_consent.yaml) | tested |
| T1621 Multi-Factor Authentication Request Generation | CredentialAccess | [mfa_fatigue](../detections/credential_access/mfa_fatigue.yaml) | tested |

To see this on the matrix, open [the ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose Open Existing Layer and upload [attack-layer.json](attack-layer.json).

## Gaps

Tactics with no finished rule: Collection, CommandAndControl, Discovery, Execution, Exfiltration, Impact, LateralMovement, Reconnaissance, ResourceDevelopment.

A technique in the table means that one rule catches one way of doing it, tested against synthetic logs. It does not
mean the technique is covered.

- Only five log tables are used. There is no network, DNS, email delivery or cloud resource log, so phishing delivery,
  command and control traffic and attacks on Azure resources are not visible.
- `AADNonInteractiveUserSignInLogs` is not used. Replayed tokens often show up only there.
- `DeviceEvents` is not used, so a tool that opens LSASS from its own code is missed.
- Slow attacks are missed. The brute force, MFA and travel rules look at a day or less.
- Linux, macOS, on-premises Active Directory (Kerberos, DCSync) and lateral movement have no rules at all.
