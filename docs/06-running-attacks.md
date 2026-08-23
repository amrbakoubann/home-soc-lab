# 06 — Running the attacks and closing the loop

Order matters: telemetry first (docs/03–05), then attack, then detect/tune.

## 1. Endpoint techniques (Atomic Red Team)
Install Invoke-Atomic on WS01, then work through `emulation/atomics/run_plan.md`.
For each test: fire it, check Kibana/Sentinel, confirm the mapped rule fires,
record time-to-detect. If it does *not* fire, that is the work — fix the rule.

## 2. Encrypted C2 (Sliver → your engine)  ← the centerpiece
Follow `emulation/sliver/profile.md`:
1. Stand up the Sliver HTTPS beacon (ATT01) and run the implant on WS01.
2. Confirm SENSOR01's Zeek logs the flows with a JA4.
3. Confirm the TLS Forensics Engine scores a `BEACON` verdict.
4. **Record the Sliver JA4** into `sliver_https_ja4.yml`, `make convert`.
5. Run the bridge → the beacon alert appears in Elastic next to the endpoint
   alerts. Write it up as `incidents/IR-001-...` (template provided).

## 3. Benchmark honestly
Run RITA over the same captures; fill in `baselines/tuning_log.md`. Say where
each detector wins.

## 4. Measure coverage & tune noise
- Update `coverage/navigator_layer.json` scores from what actually fired.
- Baseline benign traffic, find noisy rules, tune them, log before/after in
  `baselines/tuning_log.md`.

## 5. Write it up
Five incidents in `incidents/`, using `TEMPLATE.md`. This is what gets you
hired — the build is the setup, the writeups are the product.

## Safety
Everything here runs on the isolated `vmbr1` network. Never point C2 or
attack tooling at a machine or network you are not authorized to test.
