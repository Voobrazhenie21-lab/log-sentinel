# Log Sentinel

**GUI 2.0.1 · Python engine 1.3.0**

[![Tests](https://github.com/Voobrazhenie21-lab/log-sentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Voobrazhenie21-lab/log-sentinel/actions/workflows/ci.yml) · [Portfolio](https://voobrazhenie21-lab.github.io/) · [DFIR case study](https://github.com/Voobrazhenie21-lab/blue-team-incident-investigation)

Investigate Linux, Apache and Windows logs on your own computer. Select a host to review its alerts, compare timestamps and export your findings as a PDF. The desktop app opens in your browser and parses uploaded logs in memory. It works offline.

[**Download for Windows x64**](https://raw.githubusercontent.com/Voobrazhenie21-lab/log-sentinel/10a11542967ae072624ed3c2bdaf39456c078f2c/Log-Sentinel-2.0.1-Windows-x64.zip) · [Offline viewer ZIP](https://raw.githubusercontent.com/Voobrazhenie21-lab/log-sentinel/10a11542967ae072624ed3c2bdaf39456c078f2c/Log-Sentinel-Viewer.zip) · [Release notes](https://github.com/Voobrazhenie21-lab/log-sentinel/releases/tag/gui-v2.0.1) · [Руководство на русском](README-GUI.md)

![Log Sentinel showing four hosts and eleven alerts from the bundled training logs](Overview.png)

[Sample PDF](https://raw.githubusercontent.com/Voobrazhenie21-lab/log-sentinel/10a11542967ae072624ed3c2bdaf39456c078f2c/Report.pdf) · [All downloads](https://github.com/Voobrazhenie21-lab/log-sentinel/tree/downloads/gui-2.0.1)

## Try the desktop app

1. Extract the Windows ZIP and run `Log-Sentinel-2.0.1-Windows-x64.exe`. Python is included. Keep the console open and use **Ctrl+C** to exit. The executable is unsigned. [Verify the SHA-256 checksums](https://raw.githubusercontent.com/Voobrazhenie21-lab/log-sentinel/10a11542967ae072624ed3c2bdaf39456c078f2c/SHA256SUMS.txt) before running it.
2. Choose **Import** and select the four raw files in `samples/` together. Leave out `sample_report.json`, which is the precomputed report. The four logs produce **36 events and 11 alerts** across **4 hosts**.
3. Open **Timeline** to switch between alerts and parsed events. Select **Save** to add analyst notes. **History** stores saved investigations locally in an unencrypted SQLite database.
4. Export the full report with **PDF** or **JSON**. Review it for sensitive data before sharing. Extract the viewer ZIP and open Log-Sentinel.html to read JSON reports without installing Python.

On Linux, macOS or Windows with Python 3.10+ and SQLite, run the following commands from a source checkout. No additional Python packages are required at runtime.

```bash
python gui.py
```

The interface supports English and Russian. The original rule descriptions and evidence stay in the language of the report. [View the light theme and event timeline](Timeline.png) · [Open the existing CLI dashboard](https://voobrazhenie21-lab.github.io/log-sentinel/)

---

## 🎯 Overview & Purpose

During **Level 1 / Level 2 SOC alert triage** and **Digital Forensics & Incident Response (DFIR)**, analysts frequently need to correlate disparate host logs (Linux SSH/systemd, Apache web access logs, and Windows Security/Sysmon/Defender/WER events) without waiting for heavy SIEM indexing.

**Log Sentinel** is a lightweight, **zero-external-dependency** Python CLI engine designed to:
1. **Normalize** multi-platform telemetry (`Linux auth.log`, `Apache access.log`, `Windows Event JSON/JSONL/CSV`) into a unified schema.
2. **Correlate** multi-stage attack patterns across **10 high-fidelity detection rules** modeled on real-world enterprise compromises (including the `acme.skb` Active Directory & DMZ breach).
3. **Export** structured **JSON** incident reports (for SOAR/TheHive ingestion) and standalone **Dark-Mode Interactive HTML Dashboards** with forensic evidence chains and remediation playbooks.

---

## 🏗️ Architecture & Detection Pipeline

```mermaid
flowchart LR
    subgraph Telemetry["📥 Raw Host Telemetry"]
        L1["Linux /var/log/auth.log\n(SSH & systemd)"]
        L2["Apache access.log\n(DVWA / Web Requests)"]
        L3["Windows Event Logs (JSON/CSV)\n(Security 4624/4625/4768/4769,\nSysmon 10, Defender 1116/5001, WER 1001)"]
    end

    subgraph Engine["⚙️ Log Sentinel Core"]
        P["Multi-Format Parser\n& Normalizer"]
        C["Correlation Engine\n(LS-RULE-001 .. 010)"]
        M["MITRE ATT&CK &\nWazuh Rule Mapper"]
    end

    subgraph Output["📊 SOC Triage Outputs"]
        O1["CLI Console Triage Table"]
        O2["Structured JSON Report\n(TheHive / SOAR Ready)"]
        O3["Interactive HTML Dashboard\n(index.html)"]
    end

    L1 & L2 & L3 --> P --> C --> M --> O1 & O2 & O3
```

---

## 🛡️ Built-In Detection Rules & MITRE ATT&CK Matrix

| Rule ID | Alert Title | Telemetry Source | MITRE ATT&CK | Wazuh Rule Parity | Severity |
|:---|:---|:---|:---|:---|:---|
| **`LS-RULE-001`** | **Web Shell Upload & Execution** (`backdoor.php` in `/uploads/`) | Apache `access.log` | `T1505.003` (Web Shell) | Rule `31106` / `550` | 🔴 **CRITICAL** |
| **`LS-RULE-002`** | **SSH Brute-Force Followed by Successful Login / Key Injection** | Linux `auth.log` | `T1110.001` / `T1098.004` | Rule `5712` / `5720` | 🔴 **CRITICAL** |
| **`LS-RULE-003`** | **Windows RDP/Network Brute-Force Attack** (`4625` $\rightarrow$ `4624`) | Windows Security (`4625`/`4624`) | `T1110.001` / `T1021.001` | Rule `60204` | 🔴 **CRITICAL** |
| **`LS-RULE-004`** | **Kerberoasting Service Ticket Downgrade** (`RC4-HMAC 0x17`) | Windows Security (`4769`) | `T1558.003` (Kerberoasting) | Rule `60115` | 🟠 **HIGH** |
| **`LS-RULE-005`** | **Pass-the-Hash (PtH) Lateral Movement** (`LogonType 3, NtLmSsp, KeyLen 0`) | Windows Security (`4624`) | `T1550.002` (Pass the Hash) | Rule `92652` | 🔴 **CRITICAL** |
| **`LS-RULE-006`** | **Endpoint Defense Tampering** (Defender Disabled / Wazuh Stopped) | Defender (`5001`/`5007`) + `syslog` | `T1562.001` (Impair Defenses) | Rule `62152` / `506` | 🔴 **CRITICAL** |
| **`LS-RULE-007`** | **Forensic WER AppCrash of Deleted LPE Exploit** (`CVE-2019-0623.exe`) | Windows WER (`EventID 1001`) | `T1068` / `T1070.004` | Forensic WER Artifact | 🟠 **HIGH** |
| **`LS-RULE-008`** | **Malware / Mimikatz Execution via Redirected RDP Drive (`\\tsclient`)** | Defender (`1116`/`1117`) | `T1003.001` / `T1021.001` | Rule `62123` | 🔴 **CRITICAL** |
| **`LS-RULE-009`** | **Kerberos AS-REP Roasting** (`Event ID 4768`, `PreAuthType=0`, `0x17`) | Windows Security (`4768`) | `T1558.004` (AS-REP Roasting) | Rule `60116` | 🟠 **HIGH** |
| **`LS-RULE-010`** | **Sysmon LSASS Memory Credential Dumping** (`GrantedAccess=0x1010`) | Windows Sysmon (`EventID 10`) | `T1003.001` (LSASS Memory) | Rule `92910` | 🔴 **CRITICAL** |

---

## 🚀 CLI quick start

### 1. Clone & Run (Zero External Dependencies!)

Because **Log Sentinel** is built strictly on the Python 3.9+ Standard Library, it runs out-of-the-box on any air-gapped forensic workstation or incident response jumpbox:

```bash
git clone https://github.com/Voobrazhenie21-lab/log-sentinel.git
cd log-sentinel

# Run analysis against the bundled acme.skb incident logs
python -m log_sentinel analyze samples/ --json-out samples/sample_report.json --html-out index.html
```

### 2. Sample CLI Output

```text
==============================================================================
🔍 LOG SENTINEL v1.3.0 — SOC L1/L2 THREAT DETECTION & TRIAGE REPORT
==============================================================================
Total Normalized Events Parsed : 36
Total Correlated Alerts Fired  : 11
------------------------------------------------------------------------------
[1] [CRITICAL] LS-RULE-001: Web Shell Upload & Execution Detected (DVWA / Unrestricted Upload)
    Host / Source IP : web-server <- 10.0.10.254 (User: root / www-data)
    MITRE ATT&CK     : Persistence / Initial Access | T1505.003 (Server Software Component: Web Shell)
    Wazuh Equivalent : Wazuh Rule 31106 / 550 (FIM Webshell)
    Time Window      : 18/Apr/2023:12:43:00 +0000 -> 18/Apr/2023:12:51:40 +0000 (3 events)
------------------------------------------------------------------------------
[5] [CRITICAL] LS-RULE-005: Pass-the-Hash (PtH) Lateral Movement Detected (Event ID 4624 NTLM)
    Host / Source IP : dc01.acme.skb <- 10.0.30.53 (User: domainadmin)
    MITRE ATT&CK     : Lateral Movement / Defense Evasion | T1550.002 (Use Alternate Authentication Material: Pass the Hash)
    Wazuh Equivalent : Wazuh Rule 92652 (Pass-the-Hash Activity)
    Time Window      : 2023-04-19T09:34:29Z -> 2023-04-19T09:34:29Z (1 events)
------------------------------------------------------------------------------
[10] [CRITICAL] LS-RULE-010: Sysmon LSASS Memory Credential Dumping Detected (Sysmon Event ID 10)
    Host / Source IP : ws01.acme.skb <- 10.0.10.254 (User: SYSTEM)
    MITRE ATT&CK     : Credential Access | T1003.001 (OS Credential Dumping: LSASS Memory)
    Wazuh Equivalent : Wazuh Rule 92910 (Sysmon Event 10: Process Accessed lsass.exe)
    Time Window      : 2023-04-19T09:11:31Z -> 2023-04-19T09:11:31Z (1 events)
------------------------------------------------------------------------------
```

### 3. Run Unit Tests

```bash
pip install -e ".[dev]"
pytest -v
```

---

## 📂 Repository Structure

```text
log-sentinel/
├── gui.py                   # Local browser app and optional SQLite history
├── ui/                      # Offline browser assets, translations and PDF export
├── windows/                 # Portable launcher and build script
├── log_sentinel/
│   ├── __init__.py          # Package metadata (v1.3.0)
│   ├── __main__.py          # CLI entry point (python -m log_sentinel)
│   ├── cli.py               # Argument parser and workflow orchestration
│   ├── models.py            # NormalizedEvent and Alert dataclasses
│   ├── parsers.py           # Regex, CSV & JSON parsers for Linux, Apache, and Windows logs
│   ├── engine.py            # 10 SOC correlation rules & MITRE ATT&CK mapping
│   └── reporter.py          # Console, JSON, and Dark-Mode HTML Dashboard generators
├── samples/                 # Real-world forensic log dataset (modeled on acme.skb incident)
│   ├── apache_access.log
│   ├── linux_auth.log
│   ├── security_events.csv
│   ├── windows_security_events.json
│   └── sample_report.json
├── tests/
│   ├── test_gui.py          # GUI backend and sample parity tests
│   ├── ui.cjs               # Playwright browser checks
│   └── test_log_sentinel.py # Automated Pytest suite
├── index.html               # Pre-rendered Interactive SOC Dashboard for GitHub Pages
└── pyproject.toml           # PEP 621 packaging configuration
```

---

## 🗺️ Engine history (`v1.0` $\rightarrow$ `v1.3.0`)

- [x] **Pass-the-Hash Detection (`Event ID 4624`, LogonType 3, `NtLmSsp`, `KeyLength=0`)** — *Implemented in `v1.2.0` (`LS-RULE-005`, Wazuh Rule `92652` parity)*
- [x] **Automated Unit Tests (`pytest`) & GitHub Actions CI Matrix (Python 3.10–3.13)** — *Implemented in `v1.2.0`*
- [x] **Web Shell Upload (`backdoor.php`), `WER AppCrash` (`Event ID 1001`), and `\\tsclient` RDP Share Forensics** — *Implemented in `v1.2.0` (`LS-RULE-001`, `007`, `008`)*
- [x] **Interactive Dark-Mode HTML SOC Triage Dashboard & Multi-Format Support (CSV + JSON + Logs)** — *Implemented in `v1.2.0`*
- [x] **AS-REP Roasting Detection (`Event ID 4768`, `PreAuthType=0`, `0x17`)** — *Implemented in `v1.3.0` (`LS-RULE-009`, Wazuh Rule `60116` parity)*
- [x] **Sysmon Telemetry Support (`Sysmon Event ID 10 — LSASS Process Access` `0x1010`)** — *Implemented in `v1.3.0` (`LS-RULE-010`, Wazuh Rule `92910` parity)*

---

## 👨‍💻 Author

**Aleksei Zharkou** — Cybersecurity Specialist (Blue Team / SOC L1-L2 / DFIR / Pentesting)  
- 🌐 **Portfolio Website:** [voobrazhenie21-lab.github.io](https://voobrazhenie21-lab.github.io/)  
- 🔗 **LinkedIn:** [linkedin.com/in/aleksei-zharkou](https://www.linkedin.com/in/aleksei-zharkou)  
- 💬 **Telegram:** [@Voobrazhenie_20](https://t.me/Voobrazhenie_20)  
- 🐙 **GitHub Portfolio:** [github.com/Voobrazhenie21-lab](https://github.com/Voobrazhenie21-lab)
