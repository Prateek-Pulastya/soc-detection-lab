# T1053.005 — Scheduled Task (persistence)

**Tactic:** Persistence · **Telemetry:** Sysmon EID 1 (schtasks/PS) · Security 4698 ·
**Wazuh rule:** 100221 · **Sigma:** [`../../sigma/T1053.005_scheduled_task.yml`](../../sigma/T1053.005_scheduled_task.yml)

## 1. Detonate
See [atomic.md](atomic.md). Planned test: `Invoke-AtomicTest T1053.005 -TestNumbers 1`. Its output was not saved.

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.image` | not captured (the rule only matches `schtasks.exe`, `powershell.exe` or `pwsh.exe`) |
| `win.eventdata.commandLine` | not captured (the rule only matches `/create`, `Register-ScheduledTask` or `New-ScheduledTask`) |
| `win.eventdata.parentImage` | not captured |

## 3. Author
Keys on the task-creation verb across both `schtasks /create` and the PS cmdlets.

## 4. Deploy
- **Native Wazuh:** rule 100221. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
Rule **100221** fired twice at level 10 on 23 Aug 2026, both at 17:08:14 (UTC+2).

![Alerts for rule 100221](screenshots/alert.png)

**TP:** ✅ · **Latency:** not measured, because start times were not logged.

## 6. Tune
Installers and administrators create scheduled tasks too. If the rule is noisy, allow known parent processes or
task names.

**FP profile:** expected from installers, updaters and administrators. No benign test was recorded.

## 7. Map
Tagged `attack.t1053.005`. Score in the Navigator layer.

### Evidence checklist
- [x] Alert 100221 screenshot  - [x] FP note  - [ ] EID 1 field values  - [ ] Benign test  - [ ] Latency  - [ ] `Register-ScheduledTask` variant
