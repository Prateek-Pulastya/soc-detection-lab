# Atomic — T1003.001 (LSASS Memory Dump) — MARQUEE

Run inside the Windows VM, admin PowerShell, **NAT adapter disconnected**, on/after the
`clean-instrumented` snapshot. **Touches credentials — always revert the snapshot after.**

```powershell
Invoke-AtomicTest T1003.001 -ShowDetailsBrief
Invoke-AtomicTest T1003.001 -TestNumbers 2 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 2          # comsvcs.dll MiniDump of lsass (common)
Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

**Run record (27 Aug 2026, Defender real-time protection off):** the typed `rundll32` command wrote no dump file.
Test **2** (the comsvcs test in the installed version, not test 1) finished with exit code 0. No EID 10 alert reached
Wazuh. See the page for the likely cause.

**Still to do:** turn on EID 10 in the Sysmon configuration and repeat test 2.
