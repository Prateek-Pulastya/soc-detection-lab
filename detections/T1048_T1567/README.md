# T1048 / T1567 — Exfiltration over alt protocol / web service

**Tactic:** Exfiltration · **Telemetry:** Sysmon EID 3 (network connection) · EID 22 (DNS) ·
**Wazuh rule:** 100291 (+ 100292 internal tune-down) ·
**Sigma:** [`../../sigma/T1048_T1567_exfiltration.yml`](../../sigma/T1048_T1567_exfiltration.yml)

> **Honest framing:** the hardest technique to detect cleanly. Egress alone rarely proves exfil.
> This is a low-fidelity heuristic and a strong candidate for the project's **documented partial
> miss** — which is a more credible portfolio signal than a fake 10/10.

## 1. Detonate
See [atomic.md](atomic.md). The detection was tested with a direct outbound connection from PowerShell. No data was
sent, so this tests the network signal and not a real data theft:

```powershell
(New-Object System.Net.Sockets.TcpClient).Connect("8.8.8.8",443)
```

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.image` | not captured; the command runs in `powershell.exe` |
| `win.eventdata.destinationIp` / `destinationPort` | not captured; the command connects to `8.8.8.8` / `443` |
| `win.eventdata.initiated` | `true` (the rule only matches this value) |

## 3. Author
Heuristic: script/LOLBin initiating outbound to a non-private address (100291); internal
destinations tune down to 100292.

## 4. Deploy
- **Native Wazuh:** rules 100291 + 100292. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
Rule **100291** fired seven times at level 6: twice on 23 Aug 2026 (17:12:14 and 17:16:56) and five times on
27 Aug 2026 between 16:26:20 and 16:26:54 (UTC+2). None was lowered by 100292, so no destination was in its list of
internal addresses.

![Alerts for rule 100291](screenshots/alert.png)

**TP:** ✅ for the outbound connection, **not** proof of data theft · **Latency:** not measured, because start times were not logged.

## 6. Tune
**FP profile:** high. The five alerts on 27 Aug came while Atomic Red Team was downloading tools for another test
(T1055), so they were probably normal downloads. The rule cannot tell those apart from data theft.

**What it would take to use this for real:** a baseline of normal traffic volume, destination reputation and data
loss prevention. Until then, treat an alert as a lead.

## 7. Map
Tagged `attack.t1048` + `attack.t1567`. Score honestly in the Navigator layer (partial/yellow if
it can't cleanly separate from benign).

### Evidence checklist
- [x] Alert 100291 screenshot  - [x] FP reality documented  - [ ] EID 3 field values  - [ ] Latency

**Decision: detected, as a weak signal.** The rule sees the connection, not the theft.
