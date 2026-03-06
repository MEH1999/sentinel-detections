# sentinel-detections

A small library of **detection content** for Microsoft Sentinel / Defender —
KQL analytics rules and platform-agnostic Sigma rules — each mapped to
**MITRE ATT&CK**.

Built from the kind of alerting I tune day-to-day as a SOC analyst: identity
attacks, suspicious execution, and privilege abuse.

## Detections

| Rule | Platform | ATT&CK | Severity | Data source |
|------|----------|--------|----------|-------------|
| [Sign-in brute force](kql/bruteforce_signin.kql) | Sentinel (KQL) | T1110 | High | `SigninLogs` |
| [Impossible travel](kql/impossible_travel.kql) | Sentinel (KQL) | T1078.004 | Medium | `SigninLogs` |
| [Suspicious PowerShell](kql/suspicious_powershell.kql) | Defender (KQL) | T1059.001 / T1027 | High | `DeviceProcessEvents` |
| [New privileged role member](kql/new_privileged_role.kql) | Sentinel (KQL) | T1098 | High | `AuditLogs` |
| [Encoded PowerShell](sigma/win_susp_encoded_powershell.yml) | Sigma | T1059.001 / T1027 | High | process_creation |
| [Mass shadow-copy deletion](sigma/win_mass_file_deletion.yml) | Sigma | T1490 | Critical | process_creation |

## ATT&CK coverage

| Tactic | Techniques covered |
|--------|-------------------|
| Initial Access / Credential Access | T1110 Brute Force |
| Defense Evasion | T1027 Obfuscation |
| Execution | T1059.001 PowerShell |
| Persistence / Priv-Esc | T1098 Account Manipulation, T1078 Valid Accounts |
| Impact | T1490 Inhibit System Recovery |

## Using the content

**KQL** — paste into Sentinel *Logs*, or wrap as an Analytics Rule (Scheduled query).
Each file's header notes the data source and tunable thresholds.

**Sigma** — convert to your SIEM's query language with
[`sigma-cli`](https://github.com/SigmaHQ/sigma-cli):

```bash
pip install sigma-cli
sigma convert -t kusto sigma/win_susp_encoded_powershell.yml   # -> Sentinel KQL
```

## Notes

- Thresholds are starting points — baseline against your own environment before
  turning rules into paging alerts.
- Rules favour readability and low false-positive design (windows, joins to
  success events, allow-list hooks) over raw coverage.

## Skills demonstrated

- KQL: `summarize`, `join`, `serialize`/`prev()`, `bin()`, dynamic parsing of
  `AuditLogs` / `SigninLogs`
- Detection engineering & MITRE ATT&CK mapping
- Sigma rule authoring and SIEM-agnostic conversion
