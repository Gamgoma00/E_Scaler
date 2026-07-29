#!/usr/bin/env bash
# Escaler - Linux Privilege Escalation Auditor (enhanced)
# Author: Gamgoma00
# Usage: chmod +x escaler.sh && ./escaler.sh

set -o errexit
set -o nounset
set -o pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_banner() {
  echo -e "${GREEN}"
  echo "  ______                     __            "
  echo " / ____/____  _____ ____ _ / /___   _____ "
  echo " / __/  / ___/ / ___// __ \`/ // _ \ / ___/ "
  echo "/ /___ (__  )/ /__ / /_/ // //  __// /     "
  echo "/_____/ /____/ \___/ \__,_//_/ \___//_/      "
  echo -e "${NC}"
  echo -e "${YELLOW}[*] Linux Privilege Escalation Checker - Escaler${NC}\n"
}

section() { echo -e "${BLUE}==> $1${NC}"; }

safe_run() {
  # run a command and print its output without exiting the script on failure
  if ! output=$("$@" 2>&1); then
    echo "  (error running: $* )"
    echo "  $output"
    return 1
  else
    echo "$output"
    return 0
  fi
}

# ----------------------------
# System / basic checks
# ----------------------------
sys_info() {
  section "System information"
  echo "Kernel: $(uname -srmo)"
  if [ -f /etc/os-release ]; then
    echo "OS Release:"
    grep -E "^(NAME|VERSION|ID|VERSION_ID)=" /etc/os-release | sed 's/^/  /'
  fi
  echo ""
}

uptime_and_users() {
  section "Uptime and users"
  safe_run uptime -p || true
  echo "Currently logged users:"
  safe_run who || true
  echo ""
}

# ----------------------------
# Sudo & CVE lookup
# ----------------------------
get_sudo_version() {
  if command -v sudo >/dev/null 2>&1; then
    # Try to parse common sudo -V / sudo --version outputs
    verline=$(sudo -V 2>/dev/null | head -n 1 || true)
    # fallback to "sudo --version"
    if [ -z "$verline" ]; then
      verline=$(sudo --version 2>/dev/null | head -n 1 || true)
    fi
    echo "${verline}"
  else
    echo ""
  fi
}

sudo_cve_lookup() {
  section "Sudo: version & CVE lookup"
  verline=$(get_sudo_version)
  if [ -z "$verline" ]; then
    echo "  sudo: not installed or cannot determine version"
    return
  fi
  echo "  $verline"
  # extract version token (best-effort)
  version_token=$(echo "$verline" | grep -oE '[0-9]+(\.[0-9]+){0,3}([a-z0-9._-]*)' || true)
  if [ -z "$version_token" ]; then
    echo "  Could not parse version token from sudo output."
    return
  fi
  echo "  parsed version: $version_token"
  echo "  Trying online CVE search (if network is available)..."

  # try cve.circl.lu API (best-effort). If not available, fall back to local db.
  if command -v curl >/dev/null 2>&1; then
    # try a couple of public endpoints (best-effort; may be blocked)
    online_hit=false

    # 1) cve.circl.lu search by keyword
    if curl -s --head "https://cve.circl.lu/" | head -n 1 | grep -q "HTTP"; then
      curl -s "https://cve.circl.lu/api/search/sudo" | grep -i "$version_token" -B2 -A4 || true
      online_hit=true
    fi

    # 2) search cve.org HTML (simple fallback)
    if ! $online_hit; then
      curl -s "https://www.cve.org/search?query=sudo" | sed -n '1,120p' || true
    fi
  else
    echo "  curl is not installed; skipping online lookup."
  fi

  # Local fallback: check vulnerabilities/sudo.json if present
  if [ -f "./vulnerabilities/sudo.json" ]; then
    echo ""
    echo "  Checking local vulnerabilities database (vulnerabilities/sudo.json)..."
    if command -v jq >/dev/null 2>&1; then
      jq --arg v "$version_token" '.[] | select(.affected_version != null) | if (.affected_version | test($v)) then . else empty end' ./vulnerabilities/sudo.json || true
    else
      # simple grep fallback
      grep -i "$version_token" ./vulnerabilities/sudo.json || true
    fi
  else
    echo "  No local vulnerabilities file found at ./vulnerabilities/sudo.json (optional)."
  fi
  echo ""
}

# ----------------------------
# SUID / SGID focused checks
# ----------------------------
suid_checks() {
  section "SUID / SGID enumeration"
  echo "  Listing all SUID binaries (top results):"
  find / -xdev -type f -perm /4000 -print 2>/dev/null | while read -r f; do
    ls -ld "$f" 2>/dev/null || true
  done | head -n 200 | sed 's/^/    /' || true

  echo ""
  echo "  Listing SGID binaries (top results):"
  find / -xdev -type f -perm /2000 -print 2>/dev/null | while read -r f; do
    ls -ld "$f" 2>/dev/null || true
  done | head -n 200 | sed 's/^/    /' || true

  echo ""
  echo "  Filtering SUID/SGID for commonly-abused binaries:"
  suspicious_list="nmap find awk perl python ruby gcc g++ tar unzip unzipless vim view less more rsync bash dash zsh pkexec run-parts"
  # Print matches
  for name in $suspicious_list; do
    if command -v "$name" >/dev/null 2>&1; then
      # find SUID/SGID occurrences by name
      find / -xdev -type f -name "$name" -perm /6000 -print 2>/dev/null | sed 's/^/    /' || true
    fi
  done
  echo ""
  echo "  Note: Absence here doesn't mean safe — review all SUID/SGID binaries manually."
  echo ""
}

# ----------------------------
# Cron & scheduled tasks checks
# ----------------------------
cron_checks() {
  section "Cron & scheduled tasks"
  echo "  System cron directories (/etc/cron*, /etc/crontab):"
  ls -la /etc/cron* 2>/dev/null | sed 's/^/    /' || true
  echo ""
  if [ -r /etc/crontab ]; then
    echo "  /etc/crontab:"
    sed -n '1,120p' /etc/crontab | sed 's/^/    /' || true
  fi
  echo ""

  echo "  Systemd timers (if systemd present):"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl list-timers --all --no-legend 2>/dev/null | sed 's/^/    /' | head -n 50 || true
  else
    echo "    systemctl not available"
  fi
  echo ""

  echo "  User crontabs (if readable):"
  if [ -d /var/spool/cron ] || [ -d /var/spool/cron/crontabs ]; then
    for u in $(cut -d: -f1 /etc/passwd); do
      if crontab -l -u "$u" >/dev/null 2>&1; then
        echo "    Crontab for $u:"
        crontab -l -u "$u" 2>/dev/null | sed 's/^/      /' || true
      fi
    done
  else
    echo "    /var/spool/cron* not accessible or not present"
  fi
  echo ""

  echo "  Searching for writable scripts referenced by cron (/etc/cron*, /var/spool/cron*):"
  # naive: search for files referenced in cron dirs that are writable
  grep -R --line-number -h -I -E '\.sh|/bin/|/usr/|/home/' /etc/cron* /var/spool/cron* 2>/dev/null | sed 's/^/    /' | head -n 200 || true

  echo ""
  echo "  Tip: Inspect files called by cron for world-writable permissions or owned by untrusted users."
  echo ""
}

# ----------------------------
# Other useful checks
# ----------------------------
useful_binaries() {
  section "Potentially interesting binaries"
  for bin in gcc cc python perl ruby node go javac curl wget nc netcat socat nmap; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "    $bin -> $(command -v $bin)"
    fi
  done
  echo ""
}

# ----------------------------
# Quick suggestions & finish
# ----------------------------
quick_suggestions() {
  section "Quick suggestions"
  echo "  - Inspect any world-writable scripts executed by root/system services."
  echo "  - Audit SUID binaries and cross-check versions against advisories."
  echo "  - Check cron jobs and systemd timers for scripts that are writable or in user-writable dirs."
  echo "  - If possible, snapshot system state (files, process list) before testing."
  echo ""
}

main() {
  print_banner
  sys_info
  uptime_and_users
  sudo_cve_lookup
  suid_checks
  cron_checks
  useful_binaries
  quick_suggestions
  echo -e "${GREEN}[+] Scan complete.${NC}"
}

main "$@"
