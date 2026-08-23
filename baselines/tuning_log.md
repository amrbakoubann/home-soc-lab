# Alert tuning & benchmark log

Two numbers make a lab credible: **coverage** (did you detect it) and
**noise** (can an analyst live with the alert volume). This log tracks the
second, plus the RITA benchmark for the beacon detector.

## Benign baseline
Method: run only the benign clients (no attacks) for `NN` days and count
alerts per rule. High-volume rules get tuned, not deleted.

| Rule | Alerts / day (before) | Change made | Alerts / day (after) |
|---|---|---|---|
| domain_recon_commands.yml | NN | add admin-account filter | NN |
| registry_run_key.yml | NN | filter signed installers | NN |
| wmi_remote_process.yml | NN | scope to non-admin parents | NN |

**Result:** reduced total alert volume by `NN%` while keeping true-positive
coverage on the emulated techniques.

## RITA benchmark (beacon detector)
Method: run [RITA](https://github.com/activecm/rita) over the same captures
the TLS Forensics Engine scored, compare beacon calls.

| Capture | Engine verdict | Engine score | RITA beacon score | Agree? |
|---|---|---|---|---|
| sliver_30s_jitter10 | BEACON | 0.NN | 0.NN | |
| benign_browsing | BENIGN | 0.NN | 0.NN | |
| long_poll_api | ? | 0.NN | 0.NN | |

**Honest read:** where RITA wins and where the model wins, and why. This
paragraph is worth more in an interview than another point of recall.
