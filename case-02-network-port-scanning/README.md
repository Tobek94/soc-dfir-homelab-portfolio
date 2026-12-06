# Case #02: Suspicious Network Port Scanning

[← Back to Portfolio Overview](../README.md)

## 1. Executive Summary

| Case Attribute | Details |
| :--- | :--- |
| **Case ID / TLP** | Case #02 / `TLP:CLEAR` |
| **Severity / Classification** | Low / True Positive (Authorized Internal Reconnaissance) |
| **MITRE ATT&CK** | [T1046](https://mitre.org) — Network Service Discovery |
| **Detection Source** | Suricata IDS (SID `1000001`) integrated with Wazuh SIEM (Rule `86601`) |
| **Source → Destination** | `192.168.1.125` (Mac Mini) → `192.168.1.17` (`soc-win11`) |
| **Event Timestamp** | `2026-12-05 21:15:15 UTC` |

**Summary:** Suricata IDS detected TCP SYN port scanning activity during offline PCAP analysis and forwarded the alert to Wazuh SIEM (`Rule 86601`). Packet inspection in Wireshark confirmed a vertical port scan originating from `192.168.1.125` targeting `192.168.1.17` across 4,036 TCP conversations. Asset correlation verified both hosts as authorized laboratory systems, confirming a True Positive detection of scheduled internal reconnaissance with zero exploitation impact.

---

## 2. Investigation Workflow

### Step 01 — Detection Validation
* **IDS Signature:** Suricata SID `1000001` (*SOC LAB - Possible TCP SYN port scan*, Category: *Attempted Information Leak*).
* **SIEM Correlation:** Ingested into Wazuh under Rule `86601` (Level `3/15`).
* **Validation:** Cross-referenced the Wazuh JSON alert against the raw PCAP capture (`SOC-PORTFOLIO-002.pcapng`), confirming genuine SYN probe bursts.

### Step 02 — Network Traffic Analysis (Wireshark)
* **Capture File:** `SOC-PORTFOLIO-002.pcapng`
* **Flow Statistics:** Wireshark *TCP Conversations* analysis recorded `4,036` TCP conversations between the two endpoints.
* **Targeted Ports:** Probes targeted multiple standard infrastructure and administrative ports, including:
  * File Transfer / Remote Access: `21` (FTP), `22` (SSH), `23` (Telnet), `3389` (RDP)
  * Web & DNS: `53` (DNS), `80` (HTTP), `443` (HTTPS)
  * Windows Services: `135` (RPC), `139` (NetBIOS), `445` (SMB)
* **Pattern Identification:** Single source probing multiple destination ports on a single target host confirms a **vertical port scan** (`T1046`).

### Step 03 — Asset Identification & Scope Assessment
* **Source Host:** `192.168.1.125` — Mac Mini (Authorized analyst/scanning workstation).
* **Target Host:** `192.168.1.17` — `soc-win11` (Windows 11 endpoint, Wazuh Agent ID `003`).
* **24-Hour SIEM Sweep:** Queried Wazuh for Rule `86601` and SID `1000001` over the preceding 24 hours. Confirmed `2` matching alerts between the same pair of hosts and `0` additional targeted endpoints.
* **Threat Intelligence Check:** Both IPs reside within the private RFC 1918 laboratory subnet (`192.168.1.0/24`); external TI enrichment was unnecessary.

---

## 3. Extracted Observables

| Type | Value | Context |
| :--- | :--- | :--- |
| **IP Address** | `192.168.1.125` | Source of TCP SYN scan (Authorized Mac Mini workstation) |
| **IP Address** | `192.168.1.17` | Destination target host (`soc-win11`, Wazuh Agent `003`) |

---

## 4. Conclusion & Response Playbook

* **Final Classification:** True Positive — authorized internal network reconnaissance.
* **Actions Taken:** Validated IDS-to-SIEM alerting pipeline; no containment or escalation required.
* **Production Playbook (If Unauthorized Scan):**
  1. Block source IP `192.168.1.125` at the internal firewall / network ACL.
  2. Audit exposed services and firewall rules on target `192.168.1.17` (specifically ports `135`, `139`, `445`, and `3389`).
  3. Review Windows Security logs (`Event ID 4625`) on `soc-win11` for follow-up brute-force or credential-stuffing attempts.

---

## 5. Supporting Evidence

### Wireshark TCP Conversations (Vertical Port Scan Pattern)
![Wireshark TCP Conversations](./evidence/02-wireshark-conversations.png)

### Wazuh SIEM 24-Hour Scope Query (Suricata SID 1000001)
![Wazuh Suricata Scope Query](./evidence/03-wazuh-scope-query.png)

### Raw Telemetry & Network Artifacts
* [`01-wazuh-suricata-alert.json`](./evidence/01-wazuh-suricata-alert.json) — Suricata IDS alert (`SID 1000001`) ingested into Wazuh SIEM (`Rule 86601`).
* [`SOC-PORTFOLIO-002.pcapng`](./evidence/SOC-PORTFOLIO-002.pcapng) — Network packet capture containing 4,036 TCP SYN probe conversations *(optional: upload if repository size permits)*.

