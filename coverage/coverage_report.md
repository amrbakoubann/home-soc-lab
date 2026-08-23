# Detection coverage report

Import `navigator_layer.json` into the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for the
visual. This file is the written companion.

## Summary
- Techniques emulated: `NN`
- Techniques with a committed detection: **`NN` / `NN`**
- Sigma rules: 11 (see `../detections/sigma/`)
- Converted to: Elastic EQL, Elastic Lucene, Sentinel KQL, Defender KQL

## Covered techniques
| Tactic | Technique | Rule | Confidence |
|---|---|---|---|
| Command & Control | T1071.001 / T1573.002 | ptls_beacon_confirmed, sliver_https_ja4 | High |
| Credential Access | T1003.001 | lsass_memory_access | High |
| Credential Access | T1003 | mimikatz_indicators | High |
| Persistence | T1547.001 | registry_run_key | Medium |
| Persistence | T1053.005 | scheduled_task_creation | Medium |
| Lateral Movement | T1021.002 / T1569.002 | service_install_psexec | High |
| Lateral Movement / Execution | T1047 | wmi_remote_process | Medium |
| Execution | T1059.001 | powershell_encoded_command | High |
| Discovery | T1087.002 / T1482 | domain_recon_commands | Low |
| Defense Evasion | T1070.001 | security_eventlog_cleared | High |

## Known gaps (documented, not hidden)
- No exfiltration or impact coverage yet.
- Beacon detection blind to windows longer than 10 flows or per-connection
  TLS randomization (see IR-001 §7).
