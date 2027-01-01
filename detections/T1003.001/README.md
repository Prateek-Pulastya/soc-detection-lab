# T1003.001 — LSASS Memory Dump (credential access) — MARQUEE

**Tactic:** Credential Access · **Telemetry:** Sysmon EID 10 (ProcessAccess) ·
**Wazuh rule:** 100231 · **Sigma:** [`../../sigma/T1003.001_lsass_dump.yml`](../../sigma/T1003.001_lsass_dump.yml)

This is the marquee detection — it also gets its own gap analysis in
[`../../incidents/T1003.001-lsass-dump.md`](../../incidents/T1003.001-lsass-dump.md).

## 1. Detonate
See [atomic.md](atomic.md). Tried on 27 Aug 2026 with Defender real-time protection off:

1. `rundll32.exe` with `comsvcs.dll, MiniDump`, typed in PowerShell. No dump file was written. The likely reason
   is that PowerShell misread the comma.
2. `Invoke-AtomicTest T1003.001 -TestNumbers 2` ("Dump LSASS.exe Memory using comsvcs.dll"), exit code 0. Whether
   it wrote a dump was not recorded.

**Revert the snapshot after — this touches credentials.**

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.targetImage` | no event in Wazuh |
| `win.eventdata.grantedAccess` | no event in Wazuh |
| `win.eventdata.sourceImage` | no event in Wazuh |

## 3. Author
Keys on **access to LSASS memory** (TargetImage lsass + memory-read GrantedAccess mask), excluding
known AV/EDR SourceImages — not on the dumping tool's name.

## 4. Deploy
- **Native Wazuh:** rule 100231. - **Sigma → OpenSearch / lucene / splunk:** [queries/](queries/) (portability set).

## 5. Validate
**Not detected.** Rule **100231** never fired, and a search for alerts with `targetImage` containing `lsass` found
nothing.

**Likely cause: a gap in log collection.** The [Sysmon configuration](../../deploy/sysmon/README.md) used here is
SwiftOnSecurity's, and its public version turns ProcessAccess (EID 10) off. Without that event the rule cannot fire,
even if the dump succeeds. Windows LSASS protection may also have blocked the dump. Neither has been confirmed on
the VM yet.

**To confirm:** run `Sysmon64.exe -c` on the VM, add an EID 10 include rule for `lsass.exe`, and repeat test 2.

**TP:** ❌ · **Latency:** does not apply.

## 6. Tune
Antivirus, EDR and backup tools read LSASS too. The Sigma rule already excludes Defender and the Wazuh agent
(`filter_known_av`); the matching Wazuh override, 100232, is a commented-out stub.

**FP profile:** expected from security and backup tools. Not tested, because no EID 10 events reached Wazuh.

## 7. Map
Tagged `attack.t1003.001`. Score in the Navigator layer.

### Evidence checklist
- [ ] EID 10 event  - [ ] Alert 100231  - [x] AV/EDR FP note  - [ ] Second dump method  - [x] Gap write-up
