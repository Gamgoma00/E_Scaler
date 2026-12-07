# Escaler

Escaler is a lightweight Bash script for Linux privilege-escalation enumeration. It collects selected system information and local configuration details that may be useful during an authorized security assessment. Its output is informational: it does not, by itself, confirm that a vulnerability exists or is exploitable.

## Baseline and review status

This documentation describes the script in the static-review baseline [`1b862ad61c7cdfd64eda2c168e865ef21938ec7f`](https://github.com/Gamgoma00/E_Scaler/tree/1b862ad61c7cdfd64eda2c168e865ef21938ec7f). It does not claim that runtime tests have been performed.

| Review item | Status |
| --- | --- |
| Static source review | Reviewed |
| README-to-script consistency | Reviewed and corrected in this documentation |
| Bash syntax check | Not executed |
| Runtime tests | Not executed |
| Normal/root permission comparison | Not executed |
| Output validation against a test system | Not executed |

## Current features

The following describes behavior visible in the script; it is not a claim that the script has been runtime-tested.

- **System information:** prints kernel information and selected fields from `/etc/os-release`, when available.
- **Uptime and currently logged-in users:** runs `uptime -p` and `who`.
- **Sudo version:** attempts to read the installed `sudo` version, if `sudo` is available.
- **Optional local sudo-version matching:** if `./vulnerabilities/sudo.json` exists relative to the current working directory, attempts to match the parsed version against its `affected_version` values. It uses `jq` when available and otherwise falls back to text matching with `grep`.
- **SUID/SGID enumeration:** searches with `find / -xdev` and prints up to 50 entries for each category.
- **Cron information:** lists `/etc/cron*` and, when readable, prints up to the first 120 lines of `/etc/crontab`.
- **Selected SUID/SGID checks:** checks a predefined list of binary names found through `PATH` for SUID/SGID permissions.
- **Selected available tools:** lists predefined development and networking tools found through `PATH`.

## Requirements

- Linux and Bash.
- Common command-line utilities used by the script, including `uname`, `grep`, `sed`, `uptime`, `who`, `head`, `find`, and `ls`.
- `sudo` is optional; the script attempts version detection only when it is available.
- `jq` is optional and used for structured local version matching when the local database file is present.

The script does not check or install these dependencies for you.

## Installation and usage

```bash
git clone https://github.com/Gamgoma00/E_Scaler.git
cd E_Scaler
chmod +x escaler.sh
./escaler.sh
```

The script can be launched as a regular user. Running with elevated privileges may allow access to additional files, but may also expose more system information. Use it only on systems you own or are explicitly authorized to assess.

## CVE matching limitations

The current script does not perform online CVE lookups. Local matching is attempted only if `./vulnerabilities/sudo.json` exists relative to the **current working directory**; the database is not included in the baseline repository contents. The matching is a basic regular-expression or text comparison against version strings. It does not account for distribution-specific package backports and must not be treated as confirmation that a package is vulnerable.

## Limitations and known issues

- `find / -xdev` does not traverse onto other filesystem devices, so files on separately mounted filesystems may be missed.
- Only the first 50 SUID and first 50 SGID results are printed; output is not a complete inventory when there are more matches.
- Cron inspection is limited to `/etc/cron*` and `/etc/crontab`. User crontabs and systemd timers are not inspected.
- The local sudo-version database is optional, external to the baseline repository, and dependent on the current working directory.
- Version matching is approximate and does not verify exploitability or account for package-specific patches.
- Binary checks use fixed name lists and do not cover every installed executable.
- Results are printed to the terminal; there is no dedicated output-export or report option.
- No automated tests are included in the baseline. Runtime behavior and output have not been validated as part of this static review.

## Not currently implemented

These are not features of the baseline script: systemd timer enumeration, user crontab enumeration, online CVE lookup, dedicated result export, and automated tests. Their possible addition is a separate future decision.

## Safety

Escaler performs enumeration and does not intentionally exploit vulnerabilities or modify system configuration. Review and validate its output manually, and use it only within an authorized scope.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
