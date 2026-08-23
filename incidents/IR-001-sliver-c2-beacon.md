# IR-001 — Encrypted C2 beacon from WS01 (Sliver over HTTPS)

| | |
|---|---|
| **Analyst** | Amr Bakouban |
| **Date** | 2026-09-25 |
| **Severity** | High |
| **Status** | Contained (lab) |
| **ATT&CK** | T1071.001, T1573.002, T1059.001 |

> Worked example. The `NN`/`<…>` placeholders are filled with your real
> values once you run the lab (docs/06). The structure, queries, and
> reasoning are the deliverable — this is the format SOC managers hire on.

## 1. Alert
Two independent detections fired on the same host within one window:

1. **Network model** — `PTLS-Confirmed Encrypted C2 Beacon`
   (`ptls.verdict: BEACON`), shipped into Elastic by the bridge:
   ```
   event.dataset : ptls.alerts
   source.ip     : 10.10.10.20      (WS01)
   destination.ip: 10.10.10.50      (ATT01)
   tls.client.server_name : <beacon-sni>
   tls.client.ja4         : <sliver-ja4>
   ptls.layer2_score      : 0.NN
   ```
2. **Endpoint** — `PowerShell Encoded Command Execution`
   (`powershell_encoded_command.yml`) on WS01 minutes earlier.

The two sources agreeing — one on the wire, one on the host — is what
raises this from "a model flagged something" to "investigate now."

## 2. Triage
- Asset: **WS01** (10.10.10.20), domain-joined Windows 11 workstation.
- Account: `<user>` — a standard domain user, no admin rights expected.
- Hypothesis: WS01 was compromised via an encoded PowerShell stager that
  established a Sliver implant beaconing to ATT01 over HTTPS with jitter.

## 3. Scoping
Pivot on the host over the alert window (Elastic / Kibana):
```
host.name : "WS01" and @timestamp >= "<t0>" and @timestamp <= "<t1>"
```
Corroborating findings to confirm/deny in your run:
- Parent of the encoded PowerShell (Office app? browser? `explorer.exe`?).
- Beacon periodicity in `ptls.flow.duration` — near-constant duration with
  tiny, fixed `resp_bytes` is the long-poll C2 signature the LSTM keys on.
- Whether the JA4 (`tls.client.ja4`) matches `sliver_https_ja4.yml`.
- Any lateral movement outbound from WS01 (service install / WMI rules).

## 4. Timeline
| Time (UTC) | Event | Source |
|---|---|---|
| t0 | Encoded PowerShell spawned on WS01 | Sysmon EID 1 / Elastic |
| t0+NN s | First TLS flow WS01 → ATT01:443 | Zeek ssl.log |
| t0+NN m | Layer 1 flags flow (`ai_score` 0.NN) | ptls engine |
| t0+NN m | Layer 2 confirms BEACON over 10-flow window | ptls engine |
| t0+NN m | Alert visible in Elastic via bridge | ptls.alerts |

## 5. Impact assessment
Lab, so no real data at risk. In production this is an active C2 channel on
a user workstation — assume interactive attacker access and treat WS01 as
compromised until proven otherwise.

## 6. Containment / recommendation
- Isolate WS01 from the network (host isolation / switch port).
- Disable and reset `<user>`; hunt for the same JA4 from other hosts.
- Block the beacon destination; preserve WS01 memory + disk for analysis.

## 7. Detection improvement
- **What caught it early:** the network model saw the beacon without TLS
  decryption — the host-only view alone would have needed the operator to
  run a noisy command. Two sensors, one queue.
- **Rule added:** `sliver_https_ja4.yml`, pinned to the JA4 recorded from
  this implant, so the *next* Sliver beacon fires on the first flow instead
  of waiting for the 10-flow LSTM window.
- **Gap that remains:** a beacon slower than the 10-step window, or an
  implant that randomizes its TLS stack per connection, would evade the JA4
  rule; the periodicity model still has a chance. Documented as a known
  limitation, not silently ignored.
- **Benchmark:** compared the model's verdict against RITA over the same
  capture — see `baselines/tuning_log.md`.
