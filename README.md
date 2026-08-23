# Home SOC & Detection Engineering Lab

A small enterprise network — Windows domain, endpoint + network telemetry,
SIEM — that I attack and then detect, as **detection-as-code**. Two sensors
watch every attack: an endpoint agent on the host, and a passive network
sensor running my [Passive TLS Forensics Engine](https://github.com/amrbakoubann/PassiveTLSForensicsEngine)
(my honours thesis) as a live alert source.

> **Status: actively building (Sept 2026 – present).** The detection code,
> the SIEM bridge, the CI pipeline, and the docs are complete and tested.
> Values shown as `NN` in the coverage/tuning reports are filled in as I run
> each emulation on the live lab. See the roadmap at the bottom.

---

## What's here right now (runs without any VMs)

| Area | What | Where |
|---|---|---|
| **SIEM bridge** | Maps my TLS engine's beacon verdicts → ECS alerts → Elasticsearch. Pure stdlib, unit-tested. | `bridge/` |
| **Detections** | 11 Sigma rules across 6 ATT&CK tactics, incl. encrypted-C2 | `detections/sigma/` |
| **Converted rules** | Auto-generated Elastic EQL/Lucene + Sentinel/Defender KQL | `detections/elastic/`, `detections/sentinel/` |
| **CI** | Lints Sigma, runs tests, regenerates + drift-checks outputs | `.github/workflows/` |
| **Coverage** | ATT&CK Navigator layer + written report | `coverage/` |
| **Incidents** | IR writeup template + one worked example | `incidents/` |
| **Emulation** | Atomic Red Team plan + Sliver C2 profile | `emulation/` |
| **Build docs** | Proxmox provisioning, 16 GB-safe, DC→SIEM→sensor→attacker | `docs/` |

Try it in ten seconds:
```bash
pip install -r requirements-dev.txt
make test            # bridge + rule-schema tests
make bridge-demo     # a BEACON verdict → the ECS alert the SIEM receives
make convert         # regenerate the Elastic/Sentinel rules from Sigma
```

---

## The architecture

```
                          Internet (NAT via SENSOR01)
   ┌───────────── lab 10.10.10.0/24 ──────────────┐
 DC01 .10      WS01 .20        SENSOR01 .40      ATT01 .50
 AD/DNS/GPO   Sysmon+Agent    Zeek+JA4 + engine   Kali / Sliver
                  │             (gateway)          + Atomic RT
                  │  Sysmon/Windows       │ ssl.log/conn.log
                  ▼  (ECS via Fleet)      ▼
              ┌────────────── SIEM01 .30 ──────────────┐
              │  Elastic Security  ◄── bridge (ECS) ── TLS Forensics Engine
              │  + Microsoft Sentinel (Entra ID, KQL)  │
              └── Sigma → EQL / KQL detections ────────┘
```

Full detail in [`docs/00-architecture.md`](docs/00-architecture.md).

## The centerpiece: my thesis as a SIEM sensor

Most beacon-detection projects stop at "the model scores a PCAP." This lab
takes the model's verdicts and, via [`bridge/ptls_to_ecs.py`](bridge/ptls_to_ecs.py),
maps them to Elastic Common Schema alerts (`event.kind: alert`,
`tls.client.ja4`, ATT&CK `T1071.001` / `T1573.002`, engine scores under a
namespaced `ptls.*`) and ships them to Elasticsearch — so a network-model
beacon detection sits in the **same triage queue** as a Sysmon LSASS alert.
The engine stays its own project; the bridge reads `forensics.db` by path,
so the two never couple.

## Detection-as-code

Sigma is the source of truth. CI lints every rule against the ATT&CK
taxonomy, runs the tests, and regenerates the Elastic/Sentinel outputs —
failing the build if the committed queries drift from the rules. Adding a
detection is a pull request, the way real detection teams work.

## Skills & keywords exercised

Active Directory · Group Policy · Sysmon · Windows event logs · Elastic
Security · Fleet · SIEM · Microsoft Sentinel · KQL · Defender XDR · Entra ID
· Zeek · JA4 · Sigma · EQL · MITRE ATT&CK · Atomic Red Team · Sliver C2 ·
adversary emulation · detection engineering · incident response · Docker ·
Proxmox · CI/CD · Python.

## Roadmap
- [x] SIEM bridge (engine → ECS) with tests
- [x] 11 Sigma rules + conversion pipeline + CI
- [x] ATT&CK Navigator coverage layer
- [x] IR writeup template + worked example
- [x] Full build + emulation docs
- [ ] Stand up the 5-VM lab (docs/01–04)
- [ ] Run Atomic Red Team suite, record time-to-detect
- [ ] Sliver beacon → engine → SIEM, record the JA4
- [ ] RITA benchmark + rule tuning against a benign baseline
- [ ] Five incident writeups
- [ ] Microsoft Sentinel + Entra ID + 3 KQL rules

## Ethics
Everything runs on an isolated lab network. Attack tooling and C2 are for
authorized testing of my own lab only.

---
*Author: Amr Bakouban · companion to the [Passive TLS Forensics Engine](https://github.com/amrbakoubann/PassiveTLSForensicsEngine).*
