# DetectForge — Detection-Engineering SOC Lab

Stand up a Wazuh SIEM, run MITRE ATT&CK techniques with Atomic Red Team and manual commands, and turn each
attack into a **tested, ATT&CK-mapped Sigma detection** with a documented false-positive profile
and, for the PowerShell detection, an analyst-ready incident report.

The blue-team mirror of offensive work: I don't just run attacks — I catch them.

---

## Coverage at a glance

![DetectForge — MITRE ATT&CK coverage, 7/10 techniques detected on live detonation](navigator/coverage.png)

*ATT&CK Navigator coverage layer — green = detected on live detonation, yellow = rule authored with a documented gap. Layer source: [`navigator/detectforge-coverage.json`](navigator/detectforge-coverage.json).*

## Results

> Full table: [RESULTS.md](RESULTS.md). Fill with real numbers as you go — an honest 9/10 with
> one explained miss beats a suspicious 10/10.

| Metric | Value |
|--------|-------|
| Techniques emulated | 10 (across 7 tactics) |
| **Detected (rule fired on live detonation)** | **7 / 10** |
| Documented gaps (rule authored, but no event reached Wazuh) | 3 — T1003.001, T1055, T1021.001 |
| Rules with a false-positive tune-down | 1 (T1048/T1567 internal-destination) |
| Rules proven portable (≥2 SIEM backends) | 3 |
| Native Wazuh rules authored | 13 (10 techniques) |

**Full write-up — SOC Detection Engineering Assessment: [PDF](docs/DetectForge-SOC-Report.pdf) · [Markdown](docs/SOC-Analysis-Report.md)** —
methodology, per-technique results, documented gaps, FP analysis, the AI-triage design (not yet evaluated), and recommendations.

## Detections firing in the SIEM

![DetectForge custom rules firing in Wazuh Threat Hunting](navigator/coverage-overview.png)

*Custom rules (100201–100291) firing on live attacks in the lab, each mapped to ATT&CK.
Per-technique alert evidence lives in each `detections/<Txxxx>/screenshots/` folder.*

---

## Architecture (short)

Wazuh single-node (Docker) on an Ubuntu VM + a Sysmon-instrumented Windows victim VM on an
isolated host-only network. Atomic Red Team and the manual commands run *on* the victim. Full diagram + the
**Sigma↔Wazuh bridge** rationale in [ARCHITECTURE.md](ARCHITECTURE.md).

```mermaid
flowchart LR
  ART["Atomic Red Team"] --> SYS["Sysmon + tuned config"]
  SYS --> AG["Wazuh agent"]
  AG -->|"events over isolated host-only network"| MGR["Wazuh manager (rules)"]
  MGR --> IDX["OpenSearch indexer"]
  IDX --> DSH["Dashboard / Threat Hunting"]
```

**The loop, per technique:** detonate → observe Sysmon EIDs → author Sigma (behaviour, not IOC) →
deploy to Wazuh → validate on live detonation → tune false positives → map to ATT&CK.

**Detection source of truth = Sigma** (`sigma/`, versioned in git). Wazuh isn't Sigma-native, so
each rule is authored once in Sigma, then (a) converted to an OpenSearch query with `sigma-cli`
and (b) for real-time alerts, translated into a native Wazuh XML rule. That bridge is documented,
not hidden.

---

## Techniques

**Detected 7 / 10 on live detonation.** Status: ✅ detected · ❌ rule authored, technique blocked / not exercised in lab (documented gap).

| ATT&CK | Technique | Tactic | Telemetry | Wazuh rule | Status |
|--------|-----------|--------|-----------|-----------|--------|
| [T1059.001](detections/T1059.001/) | PowerShell (encoded / cradle) | Execution | Sysmon EID 1 | 100201 | ✅ |
| [T1547.001](detections/T1547.001/) | Registry Run Key | Persistence | Sysmon EID 13 | 100211 | ✅ |
| [T1053.005](detections/T1053.005/) | Scheduled Task | Persistence | Sysmon EID 1 / 4698 | 100221 | ✅ |
| [T1003.001](detections/T1003.001/) | LSASS memory dump (**marquee**) | Credential Access | Sysmon EID 10 | 100231 | ❌ no EID 10 event; Sysmon config is the likely cause |
| [T1055](detections/T1055/) | Process Injection | Defense Evasion | Sysmon EID 8 / 10 | 100241 | ❌ injection blocked in lab |
| [T1070.001](detections/T1070.001/) | Clear Windows Event Logs | Defense Evasion | Sysmon EID 1 / 1102 | 100251/2 | ✅ |
| [T1136.001](detections/T1136.001/) | Create Local Account | Persistence | 4720 / Sysmon EID 1 | 100261/2 | ✅ |
| [T1105](detections/T1105/) | Ingress Tool Transfer | Command & Control | Sysmon EID 3 / 11 | 100271 | ✅ |
| [T1021.001](detections/T1021.001/) | Remote Desktop | Lateral Movement | 4624 type 10 | 100281 | ❌ RDP listener wouldn't bind (0x204) |
| [T1048 / T1567](detections/T1048_T1567/) | Exfil over alt protocol / web | Exfiltration | Sysmon EID 3 | 100291/2 | ✅ |

---

## What I'd improve next

- **Close the 3 gaps.** T1003.001 (LSASS): turn on ProcessAccess (EID 10) in the Sysmon
  configuration, then repeat the test. T1055 (injection): inject into a process the same user
  started, because access to the first targets was denied. T1021.001 needs a host whose RDP
  listener actually binds.
- **Add a Linux endpoint** (Ubuntu + auditd or Sysmon-for-Linux) so coverage spans OSes, not just
  Windows — most SOC roles want both.
- **Automate the detonate→validate loop in CI.** Spin an ephemeral agent, fire the atomic, assert
  the rule fires (turn the manual §5 loop into a regression test), alongside the existing
  `sigma check` gate.
- **Prove a second live SIEM.** The Sigma rules already convert to Elastic/Splunk; stand one up
  and confirm the same detections fire there, not just in Wazuh.
- **Real-time AI triage.** Promote the batch `ai-soc/` analyzer to a Wazuh Integrator that triages
  every alert ≥ level 10 as it lands, instead of a batch pull.
- **Deeper FP tuning.** Run a longer benign-activity baseline and add allowlists per rule
  (especially the dual-use encoded-PowerShell and LSASS-read cases).

---

## Repo layout

```
detectforge/
├── sigma/                    # detections — source of truth, one file per technique
├── detections/<Txxxx>/       # per-technique loop writeup + atomic cmd + converted queries
├── deploy/wazuh/             # native rules, agent config, compose override
├── deploy/sysmon/            # the Sysmon config used + why
├── navigator/                # ATT&CK Navigator coverage layer + screenshot
├── incidents/                # SOC-style incident reports
├── docs/                     # blog post + demo assets
└── .github/workflows/ci.yml  # sigma check (rule-syntax gate)
```

## Setup

See the companion `DetectForge-MANUAL-TASKS.md` for the full lab build. Quick version:
Ubuntu VM → Docker → `wazuh-docker` single-node; Windows VM → Sysmon + Wazuh agent +
Invoke-AtomicRedTeam; isolated host-only network; snapshot before every detonation.
