# Atomic — T1547.001 (Registry Run Key)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot.

```powershell
Invoke-AtomicTest T1547.001 -ShowDetailsBrief
Invoke-AtomicTest T1547.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1547.001 -TestNumbers 1          # writes a Run key value
Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup # then revert the snapshot anyway
```

**Run record (27 Aug 2026):** test 1 "Reg Key Run", exit code 0. It wrote
`HKU\<user SID>\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`. Before the fix, only built-in rule
92302 fired (16:14, 16:16 and 16:53, UTC+2). After the fix, 100211 fired at 17:09:18.

**Still to do:** run a RunOnce or HKLM variant.
