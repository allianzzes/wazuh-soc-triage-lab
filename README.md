# Wazuh SOC Triage Lab

End-to-end detection engineering and incident triage lab simulating three core endpoint security scenarios, investigated and documented using **Wazuh SIEM/XDR**.

---

## Architecture & Lab Environment

The lab consists of a centralized Wazuh server (Manager, Indexer, and Dashboard) monitoring a Linux endpoint via the Wazuh agent.

| Component / VM | Role | Key Services / Modules |
| :--- | :--- | :--- |
| **Wazuh Server** | SIEM Manager, Indexer & Dashboard | `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard` |
| **Kali Linux Endpoint** | Monitored Target Host | `wazuh-agent`, `sshd`, Syscheck (FIM), Syscollector |

---

## Detection & Triage Scenarios

### Scenario 1: SSH Brute-Force Attempt (`MITRE ATT&CK: T1110`)

**Objective:** Simulate repeated unauthorized SSH login attempts against a non-existent user on the Kali endpoint and verify alert correlation in Wazuh.

* **Simulation Method:** Executed 7 consecutive failed SSH password authentication attempts targeting an invalid account (`invaliduser`) over loopback (`127.0.0.1`) with public-key authentication disabled to force password-based failures.
  ```bash
  sh -c 'i=1; while [ "$i" -le 7 ]; do ssh -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 invaliduser@127.0.0.1; i=$((i+1)); done'
  ```
* **Triage & Investigation (`Threat Hunting → Events`):**
  * **Rule ID:** `5710` (`sshd: Attempt to login using a non-existent user`)
  * **MITRE Technique:** `T1110` (Brute Force)
  * **Source IP:** `127.0.0.1`
  * **Target User:** `invaliduser`
  ![Scenario 1 - SSH Brute Force Alert](screenshots/scenario-1-ssh-bruteforce.png)
 Repeated `Failed password for invalid user` entries in `/var/log/auth.log` triggered Rule `5710`, surfacing invalid-user login attempts alongside `T1110` context for quick triage.

---

### Scenario 2: Real-Time File Integrity Monitoring (FIM)

**Objective:** Monitor a target directory in real time and verify full lifecycle tracking (`added`, `modified`, `deleted`) alongside cryptographic file hashing.

* **Configuration & Simulation:** Configured `<directories realtime="yes">/tmp/fim_lab</directories>` inside `/var/ossec/etc/ossec.conf` on the Kali agent and performed a sequential create, append, and delete workflow on `fim_test_file.txt`:
  ```bash
  cd /tmp/fim_lab
  echo "initial test line" > fim_test_file.txt
  echo "second test line" >> fim_test_file.txt
  rm fim_test_file.txt
  ```
* **Triage & Investigation (`File Integrity Monitoring → Events`):**
  * **Rule IDs:** `554` (File added), `550` (Integrity checksum changed / modified), `553` (File deleted)
  * **Monitored Path:** `/tmp/fim_lab/fim_test_file.txt`
  * **Integrity Verification:** Captured SHA-256 hash values from the recorded FIM events
  ![Scenario 2 - File Integrity Monitoring Events](screenshots/scenario-2-fim-events.png)
Enabling `realtime="yes"` leverages `inotify` on Linux to report file additions (`554`), modifications (`550`), and deletions (`553`) immediately rather than waiting for scheduled scans, preserving SHA-256 hash visibility for triage.

---

### Scenario 3: Endpoint Vulnerability Detection

**Objective:** Validate automated software inventory collection and CVE correlation on the Kali endpoint without active exploitation.

* **Simulation Method:** Restarted `wazuh-agent` (`sudo systemctl restart wazuh-agent`) to trigger a fresh **Syscollector** OS and package inventory sync with the Wazuh manager.
* **Triage & Investigation (`Threat Intelligence → Vulnerability Detection`):**
  * **Filtered Agent:** Kali Linux Endpoint
  * **Severity Scope:** `Critical` / `High`
  * **Detected Identifier:** `CVE-2026-106443` (evaluated via Syscollector package inventory rather than a single rule ID)
  ![Scenario 3 - Vulnerability Detection Inventory](screenshots/scenario-3-vulnerability-detection.png)
Unlike log-based rules such as `5710` or FIM rules `550`/`553`/`554`, Vulnerability Detection maps installed packages from Syscollector against CVE intelligence (`CVE-2026-106443`), helping analysts prioritize high-risk package exposure proactively.

---

## Key Findings & Remediation Summary

| Scenario | Primary Telemetry Source | Recommended Defensive Action |
| :--- | :--- | :--- |
| **1. SSH Brute Force (`T1110`)** | `/var/log/auth.log` via `sshd` (Rule `5710`) | Enforce key-based SSH authentication, restrict password/root logins, and apply rate-limiting or active response. |
| **2. File Integrity Monitoring** | Linux `inotify` / Syscheck (Rules `554`, `550`, `553`) | Apply `realtime="yes"` to sensitive directories and monitor SHA-256 changes for unauthorized tampering. |
| **3. Vulnerability Detection** | Wazuh Syscollector Package Inventory (`CVE-2026-106443`) | Prioritize remediation of `Critical` and `High` vulnerable packages and review inventory regularly after updates. |
