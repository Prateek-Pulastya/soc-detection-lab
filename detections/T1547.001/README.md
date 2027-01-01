# T1547.001 — Registry Run Key (persistence)

**Tactic:** Persistence · **Telemetry:** Sysmon EID 13 (RegistryEvent SetValue) ·
**Wazuh rule:** 100211 · **Sigma:** [`../../sigma/T1547.001_registry_run_key.yml`](../../sigma/T1547.001_registry_run_key.yml)

## 1. Detonate
See [atomic.md](atomic.md). `Invoke-AtomicTest T1547.001 -TestNumbers 1` ("Reg Key Run"), exit code 0.

## 2. Observe
Values from the event of 27 Aug 2026, 16:53:21 (lab time, UTC+2). That run fired only Wazuh's built-in rule
92302, which led to the fix under "Validate".

| Field | Value observed |
|-------|----------------|
| `win.eventdata.targetObject` | `HKU\<user SID>\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team` |
| `win.eventdata.details` (value data) | `C:\Path\AtomicRedTeam.exe` |
| `win.eventdata.image` (who wrote it) | `C:\WINDOWS\system32\reg.exe` |
| `win.system.eventID` | `13` (`SetValue`) |

## 3. Author
Sigma keys on a write to any Run/RunOnce autostart location — not the payload path.

## 4. Deploy
- **Native Wazuh:** rule 100211 in `deploy/wazuh/local_rules.xml`.
- **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
The first version of 100211 stayed silent although its fields matched, because built-in rule 92302 handled the
event. After chaining 100211 to it with `<if_sid>92302</if_sid>`, **100211** fired at level 10 on 27 Aug 2026,
17:09:18.

![Alert 100211 (bottom row) next to the T1136.001 alerts](screenshots/alert.png)

**TP:** ✅ · **Latency:** not measurable. In the 16:53 event the Windows clock was about one second ahead of the
Wazuh timestamp, so the two clocks need syncing first.

## 6. Tune
Installers and updaters also write Run keys, so this rule will fire on normal software. Before real use it needs
an allowlist of trusted installers (`filter_benign` in the Sigma rule is a stub).

**FP profile:** expected from installers and updaters. No benign test was recorded.

## 7. Map
Tagged `attack.t1547.001`. Score it in [`navigator/detectforge-coverage.json`](../../navigator/detectforge-coverage.json).

### Evidence checklist
- [x] EID 13 field values  - [x] Alert 100211 screenshot  - [x] FP note  - [ ] Benign test  - [ ] Latency (sync clocks first)  - [ ] RunOnce / HKLM variant
