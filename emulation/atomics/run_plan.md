# Atomic Red Team — lab run plan

Run these on **WS01** in a PowerShell prompt (as the appropriate user) with
[Invoke-Atomic](https://github.com/redcanaryco/invoke-atomicredteam) installed.
Each row maps to a committed Sigma rule; the goal is to fire the rule, and
where it does not fire, to write the rule (that is the exercise).

| ATT&CK | Atomic test | Command | Covering rule |
|---|---|---|---|
| T1003.001 | LSASS dump | `Invoke-AtomicTest T1003.001 -TestNumbers 1` | lsass_memory_access.yml |
| T1547.001 | Run key | `Invoke-AtomicTest T1547.001 -TestNumbers 1` | registry_run_key.yml |
| T1053.005 | schtasks | `Invoke-AtomicTest T1053.005 -TestNumbers 1` | scheduled_task_creation.yml |
| T1021.002 | PsExec svc | `Invoke-AtomicTest T1021.002 -TestNumbers 2` | service_install_psexec.yml |
| T1047 | WMI exec | `Invoke-AtomicTest T1047 -TestNumbers 1` | wmi_remote_process.yml |
| T1059.001 | Encoded PS | `Invoke-AtomicTest T1059.001 -TestNumbers 1` | powershell_encoded_command.yml |
| T1087.002 | Domain recon | `Invoke-AtomicTest T1087.002 -TestNumbers 1` | domain_recon_commands.yml |
| T1070.001 | Clear log | `Invoke-AtomicTest T1070.001 -TestNumbers 1` | security_eventlog_cleared.yml |

**Always clean up:** `Invoke-AtomicTest <Txxxx> -Cleanup`.

Record, per test: did it fire? time-to-detect? which rule? Log the result in
`../../coverage/coverage_report.md` and update the Navigator layer score.
