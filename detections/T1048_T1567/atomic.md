# Atomic — T1048 / T1567 (Exfiltration over alt protocol / web service)

Run inside the Windows VM, admin PowerShell, on/after the `clean-instrumented` snapshot.
**Needs egress** — temporarily reconnect NAT for the test, then disconnect + revert. Prefer a
destination you control.

```powershell
# T1048 — exfil over alternative protocol (DNS / ICMP / non-C2 port)
Invoke-AtomicTest T1048 -ShowDetailsBrief
Invoke-AtomicTest T1048 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1048 -TestNumbers 1

# T1567 — exfil over a web service (paste/cloud)
Invoke-AtomicTest T1567 -ShowDetailsBrief
Invoke-AtomicTest T1567 -TestNumbers 1
```

**Run record (23 Aug 2026):** a direct PowerShell connection to `8.8.8.8:443` was used instead of the atomic tests.
Alerts on that day at 17:12:14 and 17:16:56 (UTC+2). Start times were not logged.

**Still to do:** run a test that really sends data, for example over DNS.
