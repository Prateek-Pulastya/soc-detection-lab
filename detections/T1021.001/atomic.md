# Atomic — T1021.001 (Remote Desktop)

Detection source is the **Security** channel (EventID 4624, LogonType 10), so ensure the agent
forwards Security (it does per `deploy/wazuh/ossec-agent-snippet.conf`). RDP needs a second host to
connect *from*; on an all-local lab the simplest real signal is an RDP session into the Windows VM.

Options to generate the logon:
- From the host (or the Ubuntu VM with an RDP client) connect via RDP to the Windows VM over
  **VMnet1** — enable Remote Desktop in the Windows VM first (System → Remote Desktop).
- Or run the atomic, which sets up / exercises RDP config:

```powershell
Invoke-AtomicTest T1021.001 -ShowDetailsBrief
Invoke-AtomicTest T1021.001 -TestNumbers 1 -GetPrereqs
Invoke-AtomicTest T1021.001 -TestNumbers 1
```

**Run record (23 and 27 Aug 2026):** the connection failed with `0x204` on both days. The service was running and
`fDenyTSConnections` was `0`, but nothing listened on port 3389. No logon event was created.

**Still to do:** repeat on a Windows machine where the listener starts.
