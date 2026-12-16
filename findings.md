# Incident Findings & Investigation Log

This document records each test performed in the lab, the alert it triggered, and my analysis.

---

## 1. Windows Failed Login Test

**Goal:** Trigger and verify a failed-authentication detection on the Windows endpoint.

**Action:** Attempted login on the Windows 10 VM with incorrect passwords (5-10 attempts), then logged in successfully.

**Alert Triggered:**
- `rule.description`: Logon Failure - Unknown user or bad password
- `rule.id`: 60122
- `rule.level`: 5

**Analysis:** Each failed attempt generated an individual alert (Windows Event ID 4625). No high-severity "multiple failures" alert was triggered in this test, unlike the Linux SSH test below. This highlights a difference in how Wazuh's default ruleset escalates Windows vs. Linux authentication failures.

---

## 2. False Positive #1 — Executable Dropped in Malware-Common Folder

**Alert Triggered:**
- `rule.description`: Executable file dropped in folder commonly used by malware
- `rule.id`: 92213
- `rule.level`: 15 (High)

**Evidence:**
- `image`: `C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe`
- `targetFilename`: `...\Temp\msedge_chrome_Unpacker_BeginUnzipping...\widevinecdm.dll`
- `user`: standard local user

**Analysis:** The parent process is a legitimate Microsoft Copilot (Edge/Chromium-based) application, and the file is part of Google's Widevine DRM component, unpacked by Chromium's component updater. The path and naming convention are consistent with normal browser update behavior. **Conclusion: False Positive.**

---

## 3. False Positive #2 — Executable Dropped in Windows Root Folder

**Alert Triggered:**
- `rule.description`: Executable file dropped in folder commonly used by malware
- `rule.id`: 92213
- `rule.level`: 15 (High)

**Evidence:**
- `image`: `C:\Windows\system32\cleanmgr.exe`
- `targetFilename`: `...\Temp\{GUID}\WimProvider.dll`
- `user`: standard local user

**Analysis:** `cleanmgr.exe` is Windows' built-in Disk Cleanup utility, located in the legitimate System32 path. The "Windows Update Cleanup" option unpacks internal servicing components (WIM/DISM-related DLLs) into a temporary GUID-named folder during cleanup, which triggered the rule. **Conclusion: False Positive.**

**Recommendation:** Rule 92213 is noisy in this environment because routine Windows maintenance tasks (updates, disk cleanup) legitimately create files in Temp folders. A tuning exception could be added for known-good parent processes (`cleanmgr.exe`, `copilotapp.exe`) with Microsoft-signed binaries, to reduce alert fatigue for analysts.

---

## 4. SSH Brute-Force Attack (Successful Detection)

**Goal:** Simulate an external brute-force attack against the Linux victim and evaluate detection.

**Attack Steps:**
1. Reconnaissance: `nmap -sS -sV 192.168.196.130` — identified port 22 (SSH) open, OpenSSH version disclosed.
2. Brute-force: `hydra -l testuser -P wordlist.txt -t 1 -W 2 ssh://192.168.196.130`

**Alerts Triggered:**
| Rule ID | Level | Description |
|---|---|---|
| 5760 | 5 | sshd: authentication failed |
| 5557 | 5 | unix_chkpwd: Password check failed |
| 5503 | 5 | PAM: User login failed |
| 2501 | 5 | syslog: User authentication failure |
| 5758 | 8 | Maximum authentication attempts exceeded |
| **40111** | **10** | **Multiple authentication failures** |

**Analysis:** Each individual failed login generated a low-severity alert, but Wazuh correctly correlated the repeated failures from the same source into a single high-severity alert (**rule 40111, level 10**), which is the clearest indicator of a brute-force attempt. Additionally, OpenSSH's own `MaxAuthTries` setting terminated the connection after a few attempts per session, slowing the attack significantly — Hydra did not recover the password in this run.

**Conclusion:** True Positive — the attack was successfully detected and correctly escalated by Wazuh's correlation rules, even though the attack itself did not succeed in cracking the password.

---

## Lessons Learned
- High rule severity does not automatically mean "malicious" — context (parent process, file path, signer) must be verified before concluding an alert is a true positive.
- Default OS behaviors (updates, cleanup utilities) can resemble attacker techniques (dropping files in Temp, DLL activity) and must be understood to avoid false escalation.
- Correlation rules (like 40111) are more valuable than single-event rules for detecting brute-force patterns, since individual failures alone are low severity.
