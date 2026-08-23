# 00 — Architecture

A small enterprise network you can attack and defend, with **two sensors
watching the same attack**: an endpoint agent on the host, and a passive
network sensor on the wire running the TLS Forensics Engine.

## Network

```
                          Internet (NAT, updates + simulated C2 egress)
                                        │
                                   vmbr0 (NAT)
                                        │
   ┌───────────── vmbr1  lab  10.10.10.0/24 ─────────────┐
   │                                                      │
 DC01 .10        WS01 .20        SENSOR01 .40        ATT01 .50
 Win Server    Win 11 victim   Zeek+JA4 + engine     Kali / Sliver
 AD/DNS/GPO    Sysmon+Agent    (default gateway)      + Atomic RT
                                        │
                                   SIEM01 .30
                                   Elastic + Fleet
```

**Traffic visibility:** SENSOR01 is the **default gateway** for the lab
subnet, so every WS01 flow transits it and Zeek sees the packets — no
virtual SPAN/port-mirror needed. Beacons from WS01 → ATT01 pass straight
through the JA4 sensor.

## Hosts (16 GB-safe profile)

| Host | OS | IP | RAM (16 GB) | RAM (32 GB) |
|---|---|---|---|---|
| DC01 | Windows Server 2022 eval | .10 | 3 GB | 4 GB |
| WS01 | Windows 11 Enterprise eval | .20 | 4 GB | 4 GB |
| SIEM01 | Ubuntu Server 22.04 | .30 | 4 GB (heap 2g) | 8 GB |
| SENSOR01 | Ubuntu Server 22.04 | .40 | 2 GB | 4 GB |
| ATT01 | Kali Linux | .50 | 2 GB | 4 GB |

On 16 GB: don't run all five at once. Two working sets —
**detection engineering** (DC01 + WS01 + SIEM01) and
**network/C2** (WS01 + SENSOR01 + ATT01 + SIEM01) — keep you under budget.
See `docs/03` for the Elastic heap trim.

## Data flows
1. WS01 → Elastic Agent (Fleet) → **SIEM01** (Sysmon + Windows events, ECS).
2. WS01 traffic → **SENSOR01** (gateway) → Zeek+JA4 → `ssl.log`/`conn.log`.
3. SENSOR01: **TLS Forensics Engine** scores flows → `forensics.db`.
4. **bridge** (`ptls_to_ecs.py`) → beacon/suspicious verdicts as ECS alerts → SIEM01.
5. (Week 6) Entra ID logs → **Microsoft Sentinel**; WS01 → Defender for Endpoint.

## Cloud half (free)
M365 **E5 Developer** tenant → Entra ID + Microsoft Sentinel + Defender XDR.
See `docs/05`.
