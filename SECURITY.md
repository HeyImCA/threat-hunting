# Security Policy

## Scope
This repository (`threat-hunting`) contains static YARA signatures, behavioral Sigma rules, and defanged threat intelligence indicators strictly for defensive security research. No live malware binaries are hosted here.

## Reporting Rule Issues or Sensitive Indicators
If you identify a false-positive issue, a detection bypass, or sensitive unredacted infrastructure that should not be posted publicly:

* **Non-Sensitive Rule Fixes / IoCs:** Open a standard issue using the **Qilin / Agenda IoC & Campaign Lead Submission** template.
* **Sensitive / Unredacted Indicators:** Do not post live malware links, credentials, or sensitive victim details in public issues. Flag the issue title with `[SENSITIVE]` without pasting raw payloads so it can be triaged safely.
