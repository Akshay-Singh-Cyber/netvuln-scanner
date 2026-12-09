# NetVuln – Automated Network Vulnerability Scanner

A Python tool that automates network reconnaissance and vulnerability mapping:

1. **Scans** targets with Nmap service/version detection (`-sV`)
2. **Maps** each detected service version to known CVEs using the NIST NVD API 2.0 (CPE-based matching)
3. **Flags** CVEs that are in the CISA Known Exploited Vulnerabilities (KEV) catalog and ranks them first
4. **Reports** findings as a ranked HTML report (CVSS v3.1 → v3.0 → v2 fallback) plus machine-readable JSON

> Only scan systems you own or have explicit written permission to test.

## Features
- Accepts a single IP, CIDR range (e.g. `192.168.56.0/24`) or hostname, with input validation
- Converts Nmap CPE 2.2 identifiers to CPE 2.3 for accurate NVD matching; falls back to keyword search
- CISA KEV enrichment: known-exploited CVEs get a KEV badge, are listed first within each service, and push their service to the top of the report; the JSON includes `kev`, `kev_date_added` and known ransomware use
- Skips CVE lookup for services without a detected version (avoids false positives)
- Respects NVD rate limits, caches repeated lookups, supports an optional `NVD_API_KEY`
- Offline mode (`--no-cve`), re-analysis of saved scans (`--from-xml`), and a saved KEV file (`--kev-file`)
- No third-party Python dependencies (standard library only)

## Usage
```bash
# Requires nmap installed (apt install nmap)
python3 netvuln.py 192.168.56.102 -p 1-10000 -o metasploitable

# Faster CVE lookups with a free NVD API key
export NVD_API_KEY=your_key
python3 netvuln.py 192.168.56.0/24

# Re-analyse an existing scan without rescanning
python3 netvuln.py --from-xml metasploitable.xml -o metasploitable

# Use a downloaded copy of the KEV catalog (e.g. no internet on the scanning box)
python3 netvuln.py --from-xml metasploitable.xml --kev-file known_exploited_vulnerabilities.json
```

## Results: Metasploitable 2 lab
Scanned in an isolated VirtualBox host-only network (`-p 1-10000`):

- 26 open services enumerated
- 240+ candidate CVEs (18 critical, 85 high, 114 medium, 24 low)
- Detected the vsftpd 2.3.4 backdoor (CVE-2011-2523) via keyword fallback, after exact CPE matching missed it (Nmap vendor `vsftpd` vs NVD `vsftpd_project`)
- KEV flagged 3 CVEs. Manual triage confirmed 1 and ruled out 2:

| CVE | Service | Applies? |
|---|---|---|
| CVE-2015-5477 | ISC BIND 9.4.2 | Yes: BIND before 9.9.7-P2, remote DoS via TKEY queries |
| CVE-2021-40438 | Apache 2.2.8 | Very likely not: mod_proxy bug from the 2.4 branch, matched through NVD's version range |
| CVE-2026-123158 | OpenSSH 4.7p1 | No: requires musl libc without PAM (e.g. Alpine); target is Ubuntu/glibc |

KEV shows that a vulnerability is exploited in the wild, not that a given host is affected, so findings still need verification.

![Sample report](report.png)

Full report: [report.pdf](report.pdf)

### Limitations found during testing
- **False positives:** version-range matching includes CVEs for other platforms (e.g. Windows-only Apache `mod_isapi`), other branches (Apache 2.4.x bugs listed against 2.2.8), and client-side bugs listed against servers (e.g. ssh-agent issues against sshd).
- **False negatives:** services without a detected version (UnrealIRCd, the port-1524 bindshell, distccd) or with only a version range (Samba `3.X - 4.X`) cannot be matched to CVEs. Version matching alone misses backdoors and misconfigurations.
- **Mixed CVSS versions:** some older CVEs only have CVSS v2 scores, so a v2 10.0 can rank above a v3.1 9.8.
- **NVD coverage:** since April 2026 NIST only fully enriches a subset of CVEs (KEV, federal-use and EO 14028 critical software), so newer CVEs may lack CPE data and be missed.

## History
Started in Feb 2024 as a simple single-port Nmap automation script; rebuilt in Nov 2026 into a full service-to-CVE vulnerability mapping tool; CISA KEV enrichment added in Dec 2026.

## Roadmap
- Add EPSS (exploit probability) scores from the FIRST API
- Prefer CVSS v3 scores in ranking and filter NVD matches by platform
- Deduplicate CVEs that appear on more than one service
- Diff two scans to show newly exposed services and fixed findings
