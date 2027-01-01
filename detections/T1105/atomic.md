# Atomic — T1105 (Ingress Tool Transfer)

Run inside the Windows VM, admin PowerShell, on/after the `clean-instrumented` snapshot.
**This test needs egress** — the download target must be reachable. Either temporarily allow the
NAT adapter for this one test (then disconnect + revert), or host the file on the Wazuh/Ubuntu VM
over VMnet1 and point the atomic at `http://<WAZUH_IP>/file`.

```powershell
Invoke-AtomicTest T1105 -ShowDetailsBrief
Invoke-AtomicTest T1105 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1105 -TestNumbers 1              # certutil/bitsadmin/curl/PowerShell download
Invoke-AtomicTest T1105 -TestNumbers 1 -Cleanup
```

**Run record (23 Aug 2026):** `certutil.exe -urlcache` was blocked by Microsoft Defender ("Access is denied").
`Invoke-WebRequest` in a new PowerShell process was given as the replacement; alert at 17:13:52 (UTC+2). Start time
was not logged.

**Still to do:** run a second downloader, such as `bitsadmin`, and save the event details.
