# Hybrid SOC & DFIR Homelab Portfolio

**Incident Triage, Threat Detection & Evidence-Aware Reporting**

* **Candidate:** [Imię i Nazwisko]
* **Background:** IT Operations Engineer (5+ years) transitioning into Security Operations (Tier 1/2 SOC)
* **Links:** [LinkedIn]([Twój link]) | [Full PDF Portfolio](./SOC_Analyst_Portfolio.pdf)

---

## 1. Lab Overview & Engineering Architecture

This repository documents a multi-layer, on-demand **SOC and DFIR laboratory** built to simulate real-world Tier 1/Tier 2 security analyst workflows—from telemetry ingestion and alert validation to packet analysis, threat intelligence enrichment, and incident reporting.

To balance high resource requirements with energy efficiency, the containerized security stack is orchestrated on-demand via custom start/stop scripts and health-check validation.

### Infrastructure Layout
* **Virtualization Host (Dell Proxmox):** Hosts the **Wazuh SIEM/XDR** Ubuntu server and the monitored **Windows 11** target endpoint (`soc-win11`, Sysmon + Wazuh Agent).
* **Containerized Security Stack (Ubuntu 24.04 on WSL2 / 64 GB RAM):** Runs **TheHive**, **Cortex**, **MISP**, **Velociraptor**, and **Greenbone/OpenVAS** via Docker Compose with bounded CPU/memory limits and log rotation.
* **Analyst Workstation (macOS / Mac Mini):** Used for remote SSH management, dashboard triage, and network traffic/PCAP analysis (**Wireshark**, **Suricata**, **Zeek**).
* **Network & Access Controls:** Isolated to the trusted local subnet using Windows Firewall rules, explicit TCP port forwarding, and configuration rollback points.

```text
+-----------------------------------------------------------------------+

|                     ANALYST WORKSTATION (macOS)                       |
|   Wireshark / Suricata / Zeek  |  SSH Management  |  Web Dashboards   |
+-----------------------------------+-----------------------------------+
                                    | (Restricted Local Subnet / TCP)
                 +------------------+------------------+

                 |                                     |
                 v                                     v
+---------------------------------+   +---------------------------------+

|    DELL PROXMOX VIRTUAL HOST    |   |  DOCKER STACK (Ubuntu / WSL2)   |
|                                 |   |                                 |
|  * Wazuh SIEM / XDR Server      |   |  * TheHive (Case Management)    |
|  * Windows 11 Endpoint          |   |  * Cortex (Automated Analyzers) |
|    (Sysmon + Wazuh Agent 003)   |   |  * MISP (Threat Intelligence)   |
|                                 |   |  * Velociraptor (DFIR Triage)   |
|                                 |   |  * Greenbone / OpenVAS          |
+---------------------------------+   +---------------------------------+
```

---

## 2. Documented Incident Investigations

All case studies follow a structured triage methodology: **Detection Validation → Artifact Collection → Deep-Dive Analysis → Scoping → MITRE ATT&CK Mapping → Closure & Playbook Recommendations**.

| Case ID | Investigation Title | MITRE ATT&CK | Core Tools Used | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **[Case #01](./case-01-encoded-powershell/README.md)** | Suspicious Encoded PowerShell Execution | `T1059.001` (PowerShell) | Wazuh, Sysmon, Velociraptor, TheHive | Benign (Authorized Simulation) |
| **[Case #02](./case-02-network-port-scanning/README.md)** | Suspicious Network Port Scanning | `T1046` (Network Service Discovery) | Suricata, Wazuh, Wireshark, TheHive | True Positive (Authorized Recon) |
| **[Case #03](./case-03-phishing-triage-ti/README.md)** | Phishing Email Triage & Threat Intelligence | `T1566` (Phishing) | TheHive, Cortex, MISP, Wazuh | Benign (Authorized Simulation) |

---

## 3. Core Competencies Demonstrated

* **SIEM & Endpoint Triage:** Validating Wazuh rules against raw Sysmon Event ID 1 telemetry, inspecting process trees, Authenticode signatures, and decoding Base64/UTF-16LE payloads.
* **Network & Packet Analysis:** Correlating Suricata IDS signatures with Wireshark TCP conversation flows to identify vertical port scanning patterns.
* **Phishing & Threat Intelligence:** Analyzing email authentication headers (`SPF`, `DKIM`, `DMARC`), extracting observables via Cortex analyzers, and structuring IOCs in MISP.
* **DFIR & Vulnerability Management:** Collecting endpoint triage artifacts with Velociraptor and executing vulnerability scan/remediation cycles using Greenbone/OpenVAS.
* **Evidence-Aware Reporting:** Documenting clear findings while explicitly noting telemetry boundaries and avoiding false assumptions.

---

*Disclaimer: All investigations, alerts, and artifacts in this repository originate from authorized laboratory simulations using synthetic data. No production or confidential telemetry is included.*
