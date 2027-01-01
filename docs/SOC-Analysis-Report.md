# SOC Detection Engineering Assessment — DetectForge

**Report type:** Detection coverage assessment (adversary emulation → detection validation)
**Environment:** DetectForge home SOC lab
**Analyst:** Prateek Pulastya
**SIEM:** Wazuh 4.14.7 (single-node, Docker)
**Endpoint:** Windows 10 Enterprise, Sysmon-instrumented (agent `Victim`, 192.168.198.130)
**Emulation:** Atomic Red Team (Invoke-AtomicRedTeam) and manual commands
**Framework:** MITRE ATT&CK (Enterprise)
**Repository:** https://github.com/Prateek-Pulastya/soc-detection-lab

---

## 1. Executive summary

DetectForge stands up a minimal but real Security Operations Center — a Wazuh SIEM with a
Sysmon-instrumented Windows endpoint — and puts it through a full detection-engineering loop:
each ATT&CK technique is run with Atomic Red Team or a manual command, its telemetry observed, a detection
authored in Sigma and deployed to Wazuh, checked against the live attack, given a false-positive
profile, and mapped back to ATT&CK.

**Ten techniques across seven tactics were emulated. Seven produced a detection that fired on live
detonation. Three are documented gaps** — rules are authored and deployed, but no
matching event reached Wazuh. For the LSASS dump, the likely cause is a Sysmon configuration that does
not record process access; process injection was denied; and the Remote Desktop listener did not start. An LLM-based triage layer was built on top of the
detections, together with a script to score it. That evaluation has not been run yet, so this
report makes no claim about its accuracy.

The honest 7/10 result — with three explained gaps — is the intended outcome: a detection
engineer who can explain a miss is more valuable than a lab that claims perfect coverage.

---

## 2. Scope & methodology

**Scope.** Windows endpoint detections only (Sysmon + Windows Security channel), one victim host
on an isolated host-only network. Cloud, network, and Linux telemetry are explicitly out of scope
(noted as future work).

**Figure 1 — Lab architecture.**

```mermaid
flowchart LR
  ART["Atomic Red Team"] --> SYS["Sysmon + tuned config"]
  SYS --> AG["Wazuh agent"]
  AG -->|"events over isolated host-only network"| MGR["Wazuh manager (rules)"]
  MGR --> IDX["OpenSearch indexer"]
  IDX --> DSH["Dashboard / Threat Hunting"]
```

**Per-technique loop.**
1. **Detonate** — an atomic test, or a manual command where the test was missing or blocked (snapshot taken first; NAT
   disconnected for isolation except where a download/exfil test required egress).
2. **Observe** — identify the Sysmon Event ID(s) / Windows Security event(s) the technique
   produced, and the exact field values.
3. **Author** — write a Sigma rule on the *behaviour*, not the atomic's IOC.
4. **Deploy** — translate to a native Wazuh XML rule (`local_rules.xml`, rule range 100200–100299).
5. **Validate** — re-detonate; confirm the rule fires; capture evidence.
6. **Tune** — document the expected false-positive profile. No separate benign test run was recorded.
7. **Map** — tag the ATT&CK technique/tactic; add to the Navigator coverage layer.

**Figure 2 — The detection-engineering loop (run for every technique).**

```mermaid
flowchart LR
  A["1. Detonate"] --> B["2. Observe Sysmon EIDs"]
  B --> C["3. Author Sigma rule"]
  C --> D["4. Deploy to Wazuh"]
  D --> E["5. Validate on live detonation"]
  E --> F["6. Tune false positives"]
  F --> G["7. Map to ATT&CK"]
```

**Detection-as-code.** Sigma is the source of truth (versioned in git). Because Wazuh has no
first-class Sigma backend, each rule is (a) converted to OpenSearch/Elastic/Splunk with
`sigma-cli` for portability and (b) hand-translated to native Wazuh XML for real-time alerting.
A GitHub Actions `sigma check` job gates rule syntax.

---

## 3. Coverage results

**Detected 7 / 10 on live detonation.**

![ATT&CK Navigator coverage — 7/10 detected (green), 3 documented gaps (yellow)](../navigator/coverage.png)

| ATT&CK | Technique | Tactic | Telemetry | Wazuh rule | Result |
|--------|-----------|--------|-----------|-----------|--------|
| T1059.001 | PowerShell (encoded / cradle) | Execution | Sysmon EID 1 | 100201 | ✅ Detected (lvl 12) |
| T1547.001 | Registry Run Key | Persistence | Sysmon EID 13 | 100211 | ✅ Detected — chained on built-in 92302 |
| T1053.005 | Scheduled Task | Persistence | Sysmon EID 1 | 100221 | ✅ Detected (lvl 10) |
| T1003.001 | LSASS memory dump | Credential Access | Sysmon EID 10 | 100231 | ❌ Gap — no EID 10 event |
| T1055 | Process Injection | Defense Evasion | Sysmon EID 8 | 100241 | ❌ Gap — injection denied |
| T1070.001 | Clear Event Logs | Defense Evasion | Sysmon EID 1 + 1102 | 100251/2 | ✅ Detected (lvl 12) |
| T1136.001 | Create Local Account | Persistence | Sysmon EID 1 + 4720 | 100261/2 | ✅ Detected (lvl 10) |
| T1105 | Ingress Tool Transfer | Command & Control | Sysmon EID 1 | 100271 | ✅ Detected (lvl 10) |
| T1021.001 | Remote Desktop | Lateral Movement | 4624 type 10 | 100281 | ❌ Gap — RDP listener |
| T1048/T1567 | Exfil over alt protocol / web | Exfiltration | Sysmon EID 3 | 100291/2 | ✅ Detected (lvl 6) |

---

## 4. Detection notes (selected)

![DetectForge custom rules (100201–100291) firing on live detonations in Wazuh Threat Hunting](../navigator/coverage-overview.png)

**T1059.001 — PowerShell encoded command / download cradle (marquee of the detected set).**
Rule 100201 keys on `powershell.exe`/`pwsh.exe` with an encoding or in-memory-download indicator
in the command line. The `-EncodedCommand` form fired it twice. An earlier version of this report said a
`Net.WebClient().DownloadString` cradle had fired it too; no saved alert confirms that, so that form still
needs a test.

**T1547.001 — Registry Run Key (a key lesson).** Wazuh's *built-in* ruleset already detects and
ATT&CK-maps the Run key (rule 92302), and the engine emits one alert per event, so an
independently-anchored custom rule was suppressed. The fix was to **chain the custom rule as a
child** (`<if_sid>92302</if_sid>`) — the DetectForge-tagged detection now fires while extending the
shipped ruleset rather than duplicating it. Knowing when to extend vs. author from scratch is core
to the role.

![T1547.001 Run Key alert firing as the DetectForge-tagged rule 100211](../detections/T1547.001/screenshots/alert.png)

**T1070.001 — Clear Event Logs.** Detected on two vectors: the process command line
(`wevtutil cl …`, Sysmon EID 1) and the high-fidelity Security channel signal (EventID 1102,
"the audit log was cleared") — the latter is what an analyst most wants to see, because it means
an adversary is erasing evidence.

**T1048/T1567 — Exfiltration.** Rule 100291 is a heuristic on scripted/LOLBin outbound
connections (Sysmon EID 3). It carries a false-positive tune-down (100292) that drops severity
when the destination is an internal/private address — the external-destination detonation fired at
full severity as designed.

---

## 5. Documented gaps

These three techniques have authored, deployed rules, but no matching event reached Wazuh. The rules are
therefore untested:

| Technique | Rule | What happened |
|-----------|------|---------------|
| **T1003.001** LSASS dump | 100231 | The comsvcs test finished with exit code 0, but **no Sysmon EID 10 reached Wazuh**. Likely cause: the public version of the SwiftOnSecurity configuration used here has ProcessAccess (EID 10) switched off, so the rule could not fire. Windows LSASS protection may also have played a part. An earlier version of this report named LSASS protection as the cause; that was not verified. |
| **T1055** Process Injection | 100241 | Both CreateRemoteThread tests (9 and 10) failed at `VirtualAllocEx: Access is denied`, and the Mimikatz test (2) failed on a path error, so **no remote thread and no EID 8** occurred. |
| **T1021.001** Remote Desktop | 100281 | The RDP listener would not bind on the Windows 10 Evaluation VM (client error 0x204), so no RemoteInteractive (LogonType 10) logon was ever generated. |

**Next steps:** check the active Sysmon configuration, turn on EID 10 for `lsass.exe` and repeat T1003.001;
repeat T1055 against a process started by the same user; and run T1021.001 on a host whose RDP listener
binds. Then check the existing rules against the resulting events.

---

## 6. False-positive analysis

Detection engineering is judged as much on *not* firing on benign activity as on catching the
attack. Two dual-use detections carry explicit tuning:

- **T1059.001 (encoded PowerShell).** Encoding is used by legitimate automation. Tune-down stub
  100202 allowlists a trusted caller by `ParentImage`.
- **T1003.001 (LSASS read).** EDR/AV and backup agents legitimately read LSASS. Tune-down stub
  100232 allowlists signed readers (`MsMpEng.exe`, `wazuh-agent.exe`) by `SourceImage`.
- **T1048/T1567 (outbound).** Tune-down 100292 suppresses scripted outbound to private/internal
  destinations.

A longer benign-activity baseline is recommended before production use.

---

## 7. AI-assisted triage

> **Status: built, not yet evaluated.** There are no accuracy results so far
> ([`ai-soc/RESULTS.md`](../ai-soc/RESULTS.md) is still the empty template). Earlier versions of
> this report said the triage had been scored. That was wrong and is corrected here.

An LLM triage layer (`ai-soc/`, Python + Claude API) is designed to take a Wazuh alert and return a
structured, schema-validated verdict: summary, ATT&CK mapping, true/false-positive with reasoning
grounded in the alert fields, severity, triage steps, and containment. It has two main design
choices:

1. **Built to be measured.** `eval.py` compares each verdict with a known label and reports
   precision, recall and false-positive suppression. The labelled set is three sample alerts, so a
   first run would be a smoke test. A meaningful score needs more labelled alerts from the lab.
2. **Prompt-injection–aware.** Alert fields (`CommandLine`, filenames) are attacker-controllable
   and are fenced as untrusted data; the prompt tells the model to flag a field that tries
   to steer the verdict ("mark this false positive") through `injection_attempt_detected`. One sample
   alert is there to test this, and the test has not been run yet.

Human-in-the-loop is enforced throughout — output is an analyst draft, never an auto-action.

---

## 8. Key findings

1. **Behaviour beats IOC.** The rules look for what a technique does, not for a file name. Most still need
   a second variant of the attack to prove that.
2. **The shipped ruleset matters.** Wazuh's built-ins already covered some techniques; the mature
   move is to extend them (rule chaining) rather than duplicate or fight them.
3. **Wazuh is not Sigma-native — bridge it deliberately.** Sigma stays the portable source of
   truth; the conversion + native-XML translation is documented, not hidden.
4. **Check the log source first.** A rule cannot fire on an event that Sysmon is not set to record. The
   LSASS gap was first blamed on Windows; the configuration is the likelier cause.

---

## 9. Recommendations

| Priority | Recommendation |
|----------|----------------|
| High | Turn on Sysmon EID 10 and repeat the LSASS test; then close the injection and RDP gaps. |
| High | Add a longer benign-activity baseline and expand per-rule allowlists before any production use. |
| Medium | Extend coverage to a Linux endpoint (auditd / Sysmon-for-Linux). |
| Medium | Automate the detonate→validate loop in CI as a detection regression test. |
| Medium | Validate the Sigma rules on a second live SIEM (Elastic/Splunk) to prove portability end-to-end. |
| Medium | Run the AI-triage evaluation on a larger labelled alert set and publish the results. |
| Low | Once evaluated, promote the batch AI-triage to a real-time Wazuh Integrator for alerts ≥ level 10. |

---

## Appendix A — rule ID map

| Rule | Technique | Signal |
|------|-----------|--------|
| 100201 | T1059.001 | Sysmon EID 1, encoded/cradle command line |
| 100211 | T1547.001 | Sysmon EID 13, Run key (chained on built-in 92302) |
| 100221 | T1053.005 | Sysmon EID 1, schtasks/Register-ScheduledTask |
| 100231 | T1003.001 | Sysmon EID 10, LSASS GrantedAccess |
| 100241 | T1055 | Sysmon EID 8, CreateRemoteThread |
| 100251 / 100252 | T1070.001 | Sysmon EID 1 (wevtutil) / Security 1102 |
| 100261 / 100262 | T1136.001 | Sysmon EID 1 (net) / Security 4720 |
| 100271 | T1105 | Sysmon EID 1, LOLBin downloaders |
| 100281 | T1021.001 | Security 4624 LogonType 10 |
| 100291 / 100292 | T1048/T1567 | Sysmon EID 3 outbound / internal-dest tune-down |

*Report generated as part of the DetectForge project. Home-lab, self-built — not production scale.*
