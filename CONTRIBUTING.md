# Contributing & IoC Submission Policy

Thank you for your interest in supporting open-source threat hunting and defensive detection engineering.

## Pull Request Policy
* **Direct Pull Requests are not accepted.** All YARA signatures, Sigma behavioral rules, and XML intelligence schemas in this repository are authored, validated (`xmllint`, `yamllint`, `sigma-cli`, `yara`), and maintained directly by **C** to ensure uniform schema structure, strict linting compliance, and false-positive control.
* Any unsolicited Pull Requests will be closed without merge.

## How to Submit IoCs & Campaign Leads
If you have verified indicators or telemetry tied to tracked campaigns (such as **Qilin / Agenda**) or emerging ransomware operations, you can submit them for review by opening an **Issue** using the **IoC / Campaign Lead Submission** template.

### Submission Requirements
1. **Public Verification Required:** Every indicator must include a verifiable public OSINT or sandbox reference (e.g., VirusTotal, MalwareBazaar, ANY.RUN, or Hybrid Analysis URL). Unverified claims will be closed.
2. **Defang All Network Indicators:** Always defang domains, URLs, IP addresses, and `.onion` mirrors (e.g., `hxxp://example[.]onion`).
3. **No Live Malware:** Never upload, link to, or attach live malware samples, droppers, or exploit payloads.

Verified submissions incorporated into `reconnaissance/`, `sigma/`, or `yara/` will be credited in the corresponding commit notes.
