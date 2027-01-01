# Atomic — T1053.005 (Scheduled Task)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot.

```powershell
Invoke-AtomicTest T1053.005 -ShowDetailsBrief
Invoke-AtomicTest T1053.005 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1053.005 -TestNumbers 1          # schtasks /create (or Register-ScheduledTask)
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

**Run record (23 Aug 2026):** two alerts for rule 100221 at 17:08:14 (UTC+2). The command output, command line and
start time were not saved.

**Still to do:** run a `Register-ScheduledTask` variant and save the event details.
