# Case #03: Phishing Email Triage & Threat Intelligence Analysis

[← Back to Portfolio Overview](../README.md)

## 1. Executive Summary

| Case Attribute | Details |
| :--- | :--- |
| **Case ID / TLP** | Case #03 / `TLP:CLEAR` |
| **Severity / Classification** | Medium / Benign (Authorized Phishing Simulation) |
| **MITRE ATT&CK** | [T1566](https://attack.mitre.org/techniques/T1566/) — Phishing |
| **Detection Source** | Manual Phishing Submission → TheHive, Cortex, MISP, Wazuh |
| **Target Environment** | Simulated Healthcare Organization (`hospital.example` / `soc-win11`) |
| **Message Timestamp** | `2026-12-05 22:38:33 UTC` |

**Summary:** Investigated a suspicious email impersonating IT support in a simulated healthcare environment, urging account verification within 60 minutes under threat of suspension. Header analysis via Cortex EmlParser revealed domain mismatches and failed email authentication (`SPF`/`DMARC` fail). Static file analysis confirmed the attached text file was benign, observables were structured into MISP, and Wazuh endpoint telemetry showed zero signs of compromise.

---

## 2. Investigation Workflow

### Step 01 — Social Engineering & Content Analysis
* **Subject:** `Urgent account verification`
* **Display Name:** `IT Support`
* **Lure Characteristics:** Classic pretexting and artificial urgency (60-minute deadline before account suspension) directing the recipient to a verification link (`hxxps://med-access[.]example/account/verify`) and an attached instruction file.

### Step 02 — Email Header & Authentication Inspection (Cortex EmlParser 2.1)
Analysis of `Suspicious_Email.eml` (`1,168 bytes`, SHA-256: `3ebb65ce2b86d844bdf720308668962133eccafad5a8d2b4b7ccbe0b8398e8e9`) identified clear spoofing indicators:
* **From:** `support@med-access.example`
* **Reply-To:** `verification@account-check.example` *(Domain mismatch)*
* **Return-Path:** `bounce@account-check.example` *(Domain mismatch)*
* **Originating Mail Server:** `mail.account-check.example` (`198.51.100.42`)
* **Authentication Results:** `SPF: Fail` | `DKIM: None` | `DMARC: Fail`
* **Timestamp Verification:** Retained the original SMTP header timestamp (`2026-12-05 23:38:33 +01:00` / `22:38:33 UTC`) after noting a 1-hour timezone normalization offset in the parser output.

### Step 03 — Static Attachment Analysis (Cortex FileInfo 8.0)
* **Attachment:** `Account_Verification.txt` (`44 bytes`, `text/plain`, Base64 MIME-encoded)
* **SHA-256:** `a58b645b5c98fa7419affada70076d3ceaf5bf3d5412b4240633aee430ec37c1`
* **Findings:** Decoded content contained only benign plain-text simulation text (`"SOC LAB - Account verification simulation."`) with no embedded scripts, URLs, or exploit payloads.

### Step 04 — Threat Intelligence Enrichment (MISP)
* Extracted `8` observables and structured them into a dedicated **MISP** event for correlation and tracking:
  * **Configuration:** Distribution: *Your organisation only* | Published: *No* | IDS Flag: *Disabled* (to prevent false positives from synthetic RFC 5737 test indicators) | Correlation: *Enabled*.
  * **External Feeds:** No external threat intelligence hits were returned for the synthetic indicators.

### Step 05 — Endpoint Telemetry & Scope Check (Wazuh)
* **Target Host:** `soc-win11` (Wazuh Agent ID `003`) over a 24-hour window.
* **Telemetry Reviewed:**
  * File Integrity Monitoring (FIM): `0` matching alerts
  * Process Creation Logs: `0` matching alerts
  * DNS Query Logs: `0` matching alerts
* **Analytical Caveat:** Documented that while no malicious activity appeared in Wazuh, the absence of alerts does not independently prove zero user interaction where endpoint telemetry coverage has not been exhaustively baselined.

---

## 3. Extracted Observables

| Type | Value | Context |
| :--- | :--- | :--- |
| **IP Address** | `198.51.100.42` | Originating sender IP (`mail.account-check.example`) |
| **Domain** | `account-check.example` | Reply-To / Return-Path infrastructure domain |
| **Domain** | `mail.account-check.example` | Sending mail server hostname |
| **Domain** | `med-access.example` | Spoofed sender & verification URL domain |
| **Email** | `support@med-access.example` | Spoofed `From` address |
| **Email** | `verification@account-check.example` | Attacker-controlled `Reply-To` address |
| **Filename** | `Account_Verification.txt` | Benign plain-text attachment |
| **SHA-256** | `a58b645b5c98fa7419affada70076d3ceaf5bf3d5412b4240633aee430ec37c1` | Hash of `Account_Verification.txt` |

---

## 4. Conclusion & Response Playbook

* **Final Classification:** Benign — authorized phishing simulation with zero endpoint compromise.
* **Actions Taken:** Documented observables in MISP and closed case in TheHive.
* **Production Playbook (If Real Phishing Campaign):**
  1. Purge the email from all organizational mailboxes via the Secure Email Gateway (SEG).
  2. Block sender domains (`account-check.example`, `med-access.example`) and IP `198.51.100.42` across SEG, DNS sinkhole, and web proxy.
  3. Query proxy and DNS logs to identify any employees who accessed `hxxps://med-access[.]example/account/verify`.
  4. Enforce immediate password resets and MFA token revocation for any affected users.

---

## 5. Supporting Evidence

### MISP Threat Intelligence Event & Extracted Observables
![MISP Event Attributes](./evidence/01-misp-event-attributes.png)

### Wazuh SIEM Endpoint & DNS Threat Hunting Query
![Wazuh DNS Scope Query](./evidence/02-wazuh-dns-scope.png)

### Raw Artifacts & Analyzer Output
* [`03-cortex-emlparser-report.json`](./evidence/03-cortex-emlparser-report.json) — Full Cortex `EmlParser` JSON output containing raw email headers, MIME attachment hashes, and extracted IOCs.

