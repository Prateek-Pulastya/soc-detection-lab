# T1136.001 — Create Local Account (persistence)

**Tactic:** Persistence · **Telemetry:** Sysmon EID 1 (net/PS) · Security 4720 ·
**Wazuh rules:** 100261 (process) + 100262 (EventID 4720) ·
**Sigma:** [`../../sigma/T1136.001_create_local_account.yml`](../../sigma/T1136.001_create_local_account.yml)

## 1. Detonate
See [atomic.md](atomic.md). Atomic Red Team reported "Found 0 atomic tests applicable to windows platform", so the
account was created directly with `net user <name> <password> /add`.

## 2. Observe
| Field | Value observed |
|-------|----------------|
| `win.eventdata.commandLine` | not captured; the command given was `net user detectforge_test <password> /add` |
| `win.system.eventID` | `4720` for rule 100262 (the rule matches only this ID) and `1` for rule 100261 |
| new account name | `detectforge_test` in the command given; not read from the alert |

## 3. Author
Process vector (100261) + authoritative 4720 audit event (100262).

## 4. Deploy
- **Native Wazuh:** rules 100261 + 100262. - **Sigma → OpenSearch:** [queries/opensearch.txt](queries/opensearch.txt).

## 5. Validate
On 27 Aug 2026 at 17:11:01 (UTC+2), **100261** fired twice and **100262** once, all at level 10. Two process alerts
fit one command, because `net.exe` starts `net1.exe` and the rule matches both.

![Alerts for rules 100261 and 100262](screenshots/alert.png)

**TP:** ✅ · **Latency:** not measured, because start times were not logged.

## 6. Tune
IT teams create local accounts too. Check who created the account and on which host, and allow known
provisioning tools.

**FP profile:** expected from IT provisioning. No benign test was recorded.

## 7. Map
Tagged `attack.t1136.001`. Score in the Navigator layer.

### Evidence checklist
- [x] Alert 100261 and 100262 (4720) screenshot  - [x] FP note  - [ ] EID 1 field values  - [ ] Latency  - [ ] `New-LocalUser` variant
