# Atomic — T1070.001 (Clear Windows Event Logs)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot. **This wipes logs — capture the alert fast, then revert.**

```powershell
Invoke-AtomicTest T1070.001 -ShowDetailsBrief
Invoke-AtomicTest T1070.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1070.001 -TestNumbers 1          # wevtutil cl / Clear-EventLog
Invoke-AtomicTest T1070.001 -TestNumbers 1 -Cleanup
```

**Run record (27 Aug 2026):** `wevtutil.exe cl Security` was used instead of the atomic test. Two runs, each firing
100252 and 100251: 16:28:39 / 16:28:40 and 16:31:55 / 16:31:56 (UTC+2). Start times were not logged.
