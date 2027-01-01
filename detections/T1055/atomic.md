# Atomic — T1055 (Process Injection)

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot. **May drop tooling — revert after.**

```powershell
Invoke-AtomicTest T1055 -ShowDetailsBrief
Invoke-AtomicTest T1055 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1055 -TestNumbers 1              # remote-thread injection into a host process
Invoke-AtomicTest T1055 -TestNumbers 1 -Cleanup
```

**Run record (27 Aug 2026, Defender real-time protection off):** test 9 at 16:19:28 and test 10 at 16:24:43 (VM time)
failed with "Access is denied" at `VirtualAllocEx`. Test 2 failed with exit code 1 on a path error. No remote thread was
created.

**Still to do:** inject into a process started by the same user, such as `notepad.exe`, and repeat.
