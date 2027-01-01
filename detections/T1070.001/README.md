# T1070.001 — Clear Windows Event Logs (defense evasion / anti-forensics)

**Tactic:** Defense Evasion · **Telemetry:** Sysmon EID 1 (process) · Security 1102 ·
**Wazuh rules:** 100251 (process) + 100252 (EventID 1102) ·
**Sigma:** [`../../sigma/T1070.001_clear_event_logs.yml`](../../sigma/T1070.001_clear_event_logs.yml)

## 1. Detonate
See [atomic.md](atomic.md). Command given: `wevtutil.exe cl Security`, run directly instead of the atomic test.
**It clears the log, so save the Wazuh alert first and then revert the VM.**

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.image` / `commandLine` | not captured; the command given was `wevtutil.exe cl Security` |
| `win.system.eventID` | `1102` for rule 100252 (the rule matches only this ID) and `1` for rule 100251 |

## 3. Author
Two detections: the process invocation (100251) and the authoritative 1102 audit event (100252).

## 4. Deploy
- **Native Wazuh:** rules 100251 + 100252. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt)
  (process vector; 1102 is Security-channel, native rule only).

## 5. Validate
Both rules fired at level 12, twice, on 27 Aug 2026 (UTC+2):

| Run | 100252 (Security 1102) | 100251 (Sysmon EID 1) |
|-----|------------------------|-----------------------|
| 1 | 16:28:39 | 16:28:40 |
| 2 | 16:31:55 | 16:31:56 |

![Alerts for rules 100251 and 100252](screenshots/alert.png)

**TP:** ✅ · **Latency:** not measured, because start times were not logged.

## 6. Tune
Clearing the Security log is rare in normal work, so every alert deserves a look. If a maintenance job does it,
allow only that host.

**FP profile:** low, expected only from maintenance. No benign test was recorded.

## 7. Map
Tagged `attack.t1070.001`. Score in the Navigator layer.

### Evidence checklist
- [x] Alert 100251 and 100252 screenshot  - [x] FP note  - [ ] EID 1 field values  - [ ] Latency

The alerts stayed in the SIEM after the local log was wiped, which is why logs are forwarded.
