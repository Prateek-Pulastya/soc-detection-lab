# T1055 — Process Injection (defense evasion)

**Tactic:** Defense Evasion / Priv Esc · **Telemetry:** Sysmon EID 8 (CreateRemoteThread) · EID 10 ·
**Wazuh rule:** 100241 · **Sigma:** [`../../sigma/T1055_process_injection.yml`](../../sigma/T1055_process_injection.yml)

## 1. Detonate
See [atomic.md](atomic.md). Three tests were tried on 27 Aug 2026 with Defender real-time protection off:

| Test | Result |
|------|--------|
| 9, CreateRemoteThread (Go) | `VirtualAllocEx` on PID 7276: "Access is denied" |
| 10, CreateRemoteThread natively (Go) | `VirtualAllocEx` on PID 11204: "Access is denied" |
| 2, LSASS via Mimikatz | exit code 1, "The filename, directory name, or volume label syntax is incorrect" |

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.sourceImage` | no event in Wazuh |
| `win.eventdata.targetImage` | no event in Wazuh |
| `win.eventdata.startModule` / `startFunction` | no event in Wazuh |

All three tests failed before a remote thread was created, so there was nothing for Sysmon to record as EID 8.

## 3. Author
Keys on a **remote thread created in a common host process**, excluding system SourceImages.
CreateRemoteThread across process boundaries is inherently suspicious.

## 4. Deploy
- **Native Wazuh:** rule 100241. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
**Not exercised.** Rule **100241** never fired, because no injection succeeded. The rule is untested.

**TP:** ❌ · **Latency:** does not apply.

## 6. Tune
Some legitimate software also injects threads. Check the source process, and add signed tools to `filter_benign`.

**FP profile:** expected from some security tools. Not tested.

## 7. Map
Tagged `attack.t1055`. Score in the Navigator layer.

### Evidence checklist
- [ ] EID 8 event  - [ ] Alert 100241  - [x] FP note  - [x] Reason for the gap
