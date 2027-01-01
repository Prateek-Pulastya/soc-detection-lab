# T1021.001 — Remote Desktop (lateral movement)

**Tactic:** Lateral Movement · **Telemetry:** Security EID 4624, LogonType 10 ·
**Wazuh rule:** 100281 · **Sigma:** [`../../sigma/T1021.001_rdp_logon.yml`](../../sigma/T1021.001_rdp_logon.yml)

> Uses the **Security** channel (not Sysmon). Confirm the agent forwards Security
> (`deploy/wazuh/ossec-agent-snippet.conf`).

## 1. Detonate
See [atomic.md](atomic.md). Remote Desktop was enabled on the Windows VM and a connection was tried from the host on
23 and 27 Aug 2026.

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.system.eventID` | no logon event (4624 expected) |
| `win.eventdata.logonType` | no logon event (10 expected) |
| `win.eventdata.ipAddress` | no logon event |
| `win.eventdata.targetUserName` | no logon event |

What was seen instead:

- Remote Desktop client error `0x204` on both days
- `fDenyTSConnections` was `0` and the `TermService` service was running
- `netstat` showed nothing listening on port 3389, also after a service restart

## 3. Author
Keys on 4624 + LogonType 10 (RemoteInteractive). Context rule — the value is *which source*.

## 4. Deploy
- **Native Wazuh:** rule 100281. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt)
  (security pipeline, not sysmon).

## 5. Validate
**Not exercised.** Without a listener no session could start, so rule **100281** had nothing to detect. Why the
listener did not start was not found.

**TP:** ❌ · **Latency:** does not apply.

## 6. Tune
Administrators use Remote Desktop normally. Alert only on logons from unexpected networks, or allow known admin hosts.

**FP profile:** high without an allowlist, because every normal Remote Desktop logon matches. Not tested.

## 7. Map
Tagged `attack.t1021.001`. Score in the Navigator layer.

### Evidence checklist
- [ ] 4624 type 10 alert  - [ ] Source IP and account  - [x] Tuning note  - [x] Reason for the gap
