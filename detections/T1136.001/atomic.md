# Atomic — T1136.001 (Create Local Account)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot. Creates a local account (persistence) — revert after.

```powershell
Invoke-AtomicTest T1136.001 -ShowDetailsBrief
Invoke-AtomicTest T1136.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1136.001 -TestNumbers 1          # net user <name> <pw> /add
Invoke-AtomicTest T1136.001 -TestNumbers 1 -Cleanup
```

**Run record (27 Aug 2026):** the installed atomics had no Windows test for this technique ("Found 0 atomic tests
applicable to windows platform"), so `net user` was used. Alerts at 17:11:01 (UTC+2): 100261 twice, 100262 once.
Start time was not logged.

**Still to do:** run the `New-LocalUser` variant.
