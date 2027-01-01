# T1059.001 — PowerShell (encoded command / download cradle)

**Tactic:** Execution · **Primary telemetry:** Sysmon EID 1 (process creation) ·
**Wazuh rule:** 100201 · **Sigma:** [`../../sigma/T1059.001_powershell_cradle.yml`](../../sigma/T1059.001_powershell_cradle.yml)

The worked example / template. Every other technique repeats this loop.

---

## 1. Detonate
See [atomic.md](atomic.md). The first try, `Invoke-AtomicTest T1059.001 -TestNumbers 1` (Mimikatz), was
stopped with "Access is denied". The detection was then tested with a harmless encoded command:

```powershell
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Get-Date'))
powershell.exe -EncodedCommand $b
```

## 2. Observe
Values from the alert of 23 Aug 2026, 16:58:44 (lab time, UTC+2):

| Field | Value observed |
|-------|----------------|
| `win.eventdata.image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `win.eventdata.commandLine` | `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand RwBlAHQALQBEAGEAdABlAA==` |
| `win.eventdata.parentImage` | not captured |

The encoded text decodes to `Get-Date`.

![Event details for the encoded command](screenshots/event-detail.png)

## 3. Author
Sigma rule keys on the technique (encoded command **or** download cradle), not the atomic's
filename. Source of truth: `sigma/T1059.001_powershell_cradle.yml`.

## 4. Deploy
- **Native Wazuh (real-time):** rule 100201 in `deploy/wazuh/local_rules.xml`.
- **Sigma → OpenSearch:** see [queries/](queries/) for the `sigma-cli` command + query.

## 5. Validate
Rule **100201** fired twice at level 12 on 23 Aug 2026: 16:54:52 and 16:58:44.

![Alerts for rule 100201](screenshots/alert.png)

**True positive:** ✅ · **Detection latency:** not measured, because start times were not logged.

## 6. Tune
**FP profile:** the test command is itself harmless, and the rule fired on it. So an encoded command alone
does not prove an attack. Administration and automation scripts also encode arguments or download from
internal addresses.

**Tuning:** the override for trusted callers (rule 100202, matched on `parentImage`) is still a commented-out
stub, because this lab has no real automation tool to allow.

## 7. Map
Tagged `attack.t1059.001`. Ensure T1059.001 is scored in
[`navigator/detectforge-coverage.json`](../../navigator/detectforge-coverage.json).

---

### Evidence checklist
- [x] Sysmon EID 1 details with matching CommandLine
- [x] Alert 100201 screenshot
- [x] FP note (the harmless command fires the rule)
- [ ] Latency
- [ ] Download cradle variant: no saved alert confirms that it fired this rule
