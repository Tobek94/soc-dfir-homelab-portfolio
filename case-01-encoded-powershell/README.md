# Case #01: Suspicious Encoded PowerShell Execution

[← Back to Portfolio Overview](../README.md)

## 1. Executive Summary

| Case Attribute | Details |
| :--- | :--- |
| **Case ID / TLP** | Case #01 / `TLP:CLEAR` |
| **Severity / Classification** | Medium / Benign (Authorized Homelab Simulation) |
| **MITRE ATT&CK** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) — Command and Scripting Interpreter: PowerShell |
| **Detection Source** | Wazuh SIEM (Rule `92057`, Level `12/15`) + Sysmon Event ID `1` |
| **Affected Endpoint** | `soc-win11` (Wazuh Agent ID `003`) |
| **Alert Timestamp** | `2026-12-05 19:48:47.840 UTC` |

**Summary:** Wazuh SIEM triggered a high-level alert (`Rule 92057`) after detecting an elevated PowerShell process launching a secondary PowerShell instance with `-NoProfile`, `-WindowStyle Hidden`, and `-EncodedCommand` flags. Analysis of Sysmon Event ID 1 telemetry, parent-child process relationships, binary signatures, and the decoded Base64/UTF-16LE payload confirmed the activity was a benign, authorized SOC homelab simulation. No malicious payload, persistence, or lateral movement occurred.

---

## 2. Investigation Workflow

### Step 01 — Detection Validation
* **Telemetry Source:** Wazuh SIEM correlated with Sysmon `Event ID 1` (Process Creation).
* **Rule Details:** Wazuh Rule `92057` (*PowerShell process spawned with encoded command and hidden window*), Rule Level `12/15`.
* **Validation:** Raw JSON telemetry (`evidence/01-wazuh-sysmon-alert.json`) confirmed that the execution flags matched suspicious obfuscation and evasion patterns (`T1059.001`), warranting full triage.

### Step 02 — Process Tree & Binary Metadata Review
Inspection of the process execution chain confirmed a Living-off-the-Land Binary (LOLBin) pattern where a legitimate Windows binary was invoked with suspicious arguments:

* **Parent Process:** `powershell.exe` | PID: `10412` | GUID: `{44b6c7be-50e8-6b14-d202-000000000a00}`
* **Child Process:** `powershell.exe` | PID: `4376` | GUID: `{44b6c7be-6a9c-6b14-be03-000000000a00}`
* **Security Context:** Executed under the same user account with `High` integrity level (elevated privileges).
* **Binary Integrity:**
  * **Original Filename:** `PowerShell.EXE`
  * **Publisher:** Microsoft Corporation
  * **SHA-256:** `D8F182560210D43BAAF767D482AD1DC1207372522E91413B9D5E515A875E552D`

### Step 03 — Payload Decoding & Behavioral Analysis
The Base64 / UTF-16LE encoded command-line argument was extracted and decoded:

```powershell
$m="$env:TEMP\SOC-LAB-PORTFOLIO-01.txt"
"Benign SOC portfolio simulation" | Set-Content $m
Start-Sleep -Seconds 3600
```

* **Behavior Breakdown:**
  1. Defines a target file path inside the user's temporary directory (`%TEMP%`).
  2. Writes a benign text string (`"Benign SOC portfolio simulation"`) to `SOC-LAB-PORTFOLIO-01.txt`.
  3. Suspends execution (`Start-Sleep`) for 3,600 seconds.
* **Assessment:** Confirmed zero malicious functionality—no external C2 callbacks, credential dumping, registry modification, or persistence mechanisms.

### Step 04 — Scope Assessment
* **Search Window:** Last 24 hours across all Wazuh-monitored endpoints.
* **Query Target:** Wazuh Rule `92057` and matching PowerShell command-line telemetry.
* **Findings:** `1` matching alert on `1` endpoint (`soc-win11`); `0` unexplained alerts across the environment.

---

## 3. Extracted Observables

| Type | Value | Context |
| :--- | :--- | :--- |
| **Filename** | `powershell.exe` | Legitimate system binary used in LOLBin execution chain |
| **Filename** | `SOC-LAB-PORTFOLIO-01.txt` | Benign test artifact created in `%TEMP%` |
| **SHA-256** | `D8F182560210D43BAAF767D482AD1DC1207372522E91413B9D5E515A875E552D` | Hash of verified `PowerShell.EXE` binary |

---

## 4. Conclusion & Response Playbook

* **Final Classification:** Benign activity — authorized security simulation.
* **Actions Taken:** Verified process termination and confirmed cleanup of `SOC-LAB-PORTFOLIO-01.txt`. Case closed without escalation.
* **Production Playbook (If Confirmed Malicious):**
  1. Isolate the affected endpoint using available EDR, firewall, or network access controls.
  2. Terminate child PID `4376` and parent PID `10412`.
  3. Collect memory dump and forensic triage package via Velociraptor.
  4. Reset credentials and revoke active sessions for the compromised user account.

---

## 5. Supporting Evidence

### Wazuh SIEM Detection View (Rule 92057 / MITRE T1059.001)
![Wazuh Encoded PowerShell Alert](./evidence/04-wazuh-alert-view.png)

### Raw Telemetry & Forensic Artifacts
* [`01-wazuh-sysmon-alert.json`](./evidence/01-wazuh-sysmon-alert.json) — Raw Wazuh / Sysmon Event ID 1 JSON telemetry (`PID 4376`, `PPID 10412`, Base64/UTF-16LE command line).
* [`02-velociraptor-process-evidence.json`](./evidence/02-velociraptor-process-evidence.json) — Velociraptor live-response process metadata, token privileges (`SeDebugPrivilege`), file hashes, and Microsoft Authenticode signature verification.
* [`03-wazuh-scope-export.csv`](./evidence/03-wazuh-scope-export.csv) — Wazuh 24-hour alert scope export confirming single-host activity (`soc-win11`).

