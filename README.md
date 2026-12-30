# Threat Hunting & Detection Engineering

Open-source threat intelligence, behavioral detection rules (Sigma), static signatures (YARA), and defanged infrastructure reconnaissance maintained by **C**.

> **Disclaimer:** This repository contains static detection logic, hashes, and defanged indicators strictly for defensive security research, threat hunting, and incident response. No live malware samples or active exploit payloads are hosted here.

---

## Repository Structure

```text
threat-hunting/
├── reconnaissance/
│   └── qilin/
│       ├── FILE_HASHES.xml   # Campaign sample hashes, mutexes, & MITRE ATT&CK mappings
│       └── onions.xml        # Defanged Tor/onion infrastructure & campaign telemetry
├── sigma/
│   └── qilin/                # Behavioral SIEM detection rules (Windows & ESXi)
└── yara/
    └── qilin/                # Static & memory hunting signatures (PE loaders & ELF)
```

---

## Active Campaign Coverage: Qilin / Agenda

### Attack Chain Overview
1. **Stage 1–2 (Windows PE Staging):** `MPRESS`-packed loaders (`FRAGTOR` / `BLIHAN` / `ZUSY` / `MSPOSER`) utilizing masquerading (`T1036`), abused or invalid Authenticode signatures (`T1553.002`), and remote process injection (`T1055`).
2. **Stage 3 (Discovery & Lateral Movement):** Security product enumeration and service termination (`T1518.001`, `T1562.001`), paired with SOCKS/HTTP proxy tunneling (`T1090`) via Chisel or Plink to reach hypervisor management interfaces.
3. **Stage 4 (Impact):** Cross-platform encryption targeting Windows systems and Linux/VMware ESXi hypervisors (`T1486`, `T1489`).

### Detection & Intelligence Matrix

| Directory | Format | Target / Behavior | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| `yara/qilin/` | YARA | `MPRESS`-packed affiliate Windows PE loaders | `T1027.002`, `T1553.002`, `T1055` |
| `yara/qilin/` | YARA | Qilin / Agenda Linux & VMware ESXi ELF encryptor | `T1486`, `T1489`, `T1518.001` |
| `sigma/qilin/` | Sigma | Remote thread injection from staging directories | `T1055`, `T1036` |
| `sigma/qilin/` | Sigma | Pre-encryption AV/EDR discovery & service termination | `T1518.001`, `T1562.001` |
| `sigma/qilin/` | Sigma | Affiliate proxy tunneling (Chisel / Plink / SOCKS) | `T1090`, `T1090.001` |
| `reconnaissance/qilin/` | XML | Sample hashes (PE loaders, `QILINLOADER`/`EMBARGO`, ESXi ELF), runtime mutexes (`RefreshRA_Mutex*`), & defanged `.onion` infrastructure | `T1027.002`, `T1574.002`, `T1569.002`, `T1090`, `T1486` |

---

## Usage

### Scanning with YARA
Run all Qilin signatures recursively against a target directory or memory dump:
```bash
yara -r yara/qilin/ /path/to/scan/
```

### Compiling Sigma Rules
Convert the behavioral rules into your SIEM's native query language using [sigma-cli](https://github.com/SigmaHQ/sigma-cli):
```bash
sigma convert -t splunk sigma/qilin/
```

---

## License
Released under the [GNU General Public License v3.0](LICENSE).
