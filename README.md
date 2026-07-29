# Escaler 🚀

**Escaler** is a lightweight Linux Privilege Escalation auditing script designed to quickly identify misconfigurations, outdated software, and potential privilege escalation vectors on Linux systems.

What changed in this update:
- Focused SUID/SGID checks and suspicious-binaries filter.
- Improved cron & scheduled tasks enumeration (system cron, user crontabs, systemd timers).
- Simple sudo version -> CVE lookup attempt (online via curl + local fallback file ./vulnerabilities/sudo.json).
- Added MIT license and GitHub Actions workflow for ShellCheck.

## Usage

```bash
# Save the script, make it executable and run
chmod +x escaler.sh
./escaler.sh
```

## Notes & Safety
- Escaler is an enumeration tool only. It does not attempt to exploit vulnerabilities.
- Many checks require read access to system files; running as root will show more information.
- CVE lookup is best-effort and may require network access.

## Contributing
If you'd like additional checks (deep CVE database, exploitability flags, automated SUID fingerprinting), open an issue or submit a PR.

## License
This project is licensed under the MIT License (see LICENSE).
