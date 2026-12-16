# Home-Soc-Lab
Home SOC lab using Wazuh, Sysmon and Kali for detection engineering practice
# Home SOC Lab

A hands-on home SOC (Security Operations Center) lab built to practice detection engineering, log analysis, and incident investigation. Built using Wazuh (SIEM), Sysmon, and Kali Linux in an isolated VMware environment.

## About Me
Aspiring SOC Analyst | BSCS | CHFI Certified | Currently working as an IT Officer, building hands-on security skills alongside my job.

## Lab Architecture

```
Kali Linux (Attacker)
   |
   |---> Windows 10 VM (Agent + Sysmon) ---+
   |                                       |
   +---> Ubuntu Desktop VM (Agent)  -------+--> Wazuh Manager + Indexer + Dashboard
                                                (Ubuntu Server, all-in-one install)
```

## Tools Used
- **Wazuh 4.14** — SIEM / XDR platform (Manager, Indexer, Dashboard)
- **Sysmon** (SwiftOnSecurity config) — detailed Windows endpoint logging
- **Kali Linux** — attack simulation (Nmap, Hydra)
- **VMware Workstation** — virtualization

## Environment
| VM | Role | OS |
|---|---|---|
| Wazuh Server | SIEM | Ubuntu Server 24.04 |
| Windows Victim | Endpoint (agent: `test-victim`) | Windows 10 Home |
| Linux Victim | Endpoint (agent: `Ubuntu-victim`) | Ubuntu Desktop |
| Attacker | Attack simulation | Kali Linux |

## What I Did
1. Installed and configured Wazuh (Manager, Indexer, Dashboard) on Ubuntu Server
2. Deployed Wazuh agents on a Windows 10 VM and an Ubuntu Desktop VM
3. Installed Sysmon on the Windows VM for detailed process/file monitoring
4. Simulated an SSH brute-force attack from Kali using Hydra against the Linux VM
5. Investigated alerts, distinguishing true positives from false positives
6. Documented findings below
## Screenshots

**Agents connected and active:**
![Agents Active](agents-active.png)

**Dashboard overview (alerts summary):**
![Dashboard Overview](dashboard-overview.png)

**Brute-force detection (rule 40111):**
![Brute Force Alert](brute-force-alert.png)

**False positive investigation (rule 92213):**
![False Positive](false-positive-92213.png)

**False positive investigation (rule 92213):**
![False Positive](false-positive1-92213.png)
## Findings & Investigations

See [`findings.md`](findings.md) for the full incident log, including:
- A failed-login (Windows) detection test
- Two investigated false positives (Sysmon-related)
- A successful SSH brute-force detection (Wazuh rule 40111, level 10)

## Key Takeaway
Not every high-severity alert is a true positive, and not every attack needs to succeed to produce useful detection data. This lab focuses on the full investigation process: alert → evidence → conclusion, the core SOC analyst workflow.
