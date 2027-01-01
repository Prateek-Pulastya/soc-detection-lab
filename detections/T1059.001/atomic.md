# Atomic — T1059.001 (PowerShell)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot.

```powershell
# list available tests for this technique
Invoke-AtomicTest T1059.001 -ShowDetailsBrief

# fetch prerequisites for test 1
Invoke-AtomicTest T1059.001 -TestNumbers 1 -GetPrereqs

# detonate test 1 (encoded / IEX download cradle)
Invoke-AtomicTest T1059.001 -TestNumbers 1

# cleanup (then revert the snapshot anyway)
Invoke-AtomicTest T1059.001 -TestNumbers 1 -Cleanup
```

**Run record (23 Aug 2026):** test 1 (Mimikatz) failed with "Access is denied". The detection was tested
with `powershell.exe -EncodedCommand RwBlAHQALQBEAGEAdABlAA==` (`Get-Date`) instead. Alerts: 16:54:52 and
16:58:44 (UTC+2). Start time was not logged.

**Still to do:** run a second form, such as a download cradle, and save the alert.
