# T1105 — Ingress Tool Transfer (command & control)

**Tactic:** Command & Control · **Telemetry:** Sysmon EID 1 (downloader) · EID 3 / 11 ·
**Wazuh rule:** 100271 · **Sigma:** [`../../sigma/T1105_ingress_tool_transfer.yml`](../../sigma/T1105_ingress_tool_transfer.yml)

## 1. Detonate
See [atomic.md](atomic.md). Microsoft Defender blocked the first try with `certutil.exe -urlcache` ("Access is
denied"). The replacement command downloads a harmless text file in a new PowerShell process:

```powershell
powershell.exe -Command "Invoke-WebRequest https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/LICENSE.txt -OutFile C:\tools\license.txt"
```

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.image` | not captured; the command given starts `powershell.exe` |
| `win.eventdata.commandLine` | not captured; see the command above |
| EID 11 target filename (dropped) | not captured; the command writes `C:\tools\license.txt` |

## 3. Author
Keys on the **download verb** across the common LOLBins, not on the URL/filename.

## 4. Deploy
- **Native Wazuh:** rule 100271. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
Rule **100271** fired four times at level 10: 23 Aug 2026 at 17:01:52 and 17:13:52, and 27 Aug 2026 at 16:26:13 and
16:26:45 (UTC+2). The 17:13:52 alert matches the time of the download above.

![Alerts for rule 100271](screenshots/alert.png)

**TP:** ✅ · **Latency:** not measured, because start times were not logged.

## 6. Tune
`curl` and `Invoke-WebRequest` are normal tools, and the rule also matches any of its programs with a web address
in the command line. Filter by parent process or by known download sources.

**FP profile:** high. The two alerts on 27 Aug came while Atomic Red Team was fetching tools for another test
(T1055), so they were probably setup downloads and not a test of this rule.

## 7. Map
Tagged `attack.t1105`. Score in the Navigator layer.

### Evidence checklist
- [x] Alert 100271 screenshot  - [x] FP note  - [ ] EID 1 field values  - [ ] Latency  - [ ] Second downloader (Defender blocked `certutil`)
