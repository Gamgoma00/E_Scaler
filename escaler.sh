#!/usr/bin/env bash
# Escaler - Linux Privilege Escalation Auditor (fixed)
# Author: Gamgoma00
# Usage: chmod +x escaler.sh && ./escaler.sh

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
  if ! output=$("$@" 2>&1); then
    echo "  (error running: $* )"
    echo "  $output"
    return 1
  else
    echo "$output"
    return 0
  fi
}

sys_info() {
  section "System information"
  echo "Kernel: $(uname -srmo 2>/dev/null || true)"
  if [ -f /etc/os-release ]; then
    echo "OS Release:"
    grep -E "^(NAME|VERSION|ID|VERSION_ID)=" /etc/os-release | sed 's/^/  /' || true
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

get_sudo_version() {
  if command -v sudo >/dev/null 2>&1; then
    verline=$(sudo -V 2>/dev/null | head -n 1 || true)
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
  version_token=$(echo "$verline" | grep -oE '[0-9]+(\.[0-9]+){0,3}([a-z0-9._-]*)' | head -n1 || true)
  if [ -z "$version_token" ]; then
    echo "  Could not parse version token from sudo output."
    return
  fi
  echo "  parsed version: $version_token"

  if [ -f "./vulnerabilities/sudo.json" ]; then
    echo ""
    echo "  Checking local vulnerabilities database..."
    if command -v jq >/dev/null 2>&1; then
      jq --arg v "$version_token" '.[] | select(.affected_version != null) | if (.affected_version | test($v)) then . else empty end' ./vulnerabilities/sudo.json 2>/dev/null || true
    else
      grep -i "$version_token" ./vulnerabilities/sudo.json || true
    fi
  fi
  echo ""
}

suid_checks() {
  section "SUID / SGID enumeration"
  echo "  Listing all SUID binaries (top 50):"
  find / -xdev -type f -perm -4000 -exec ls -ld {} + 2>/dev/null | head -n 50 | sed 's/^/    /' || true

  echo ""
  echo "  Listing SGID binaries (top 50):"
  find / -xdev -type f -perm -2000 -exec ls -ld {} + 2>/dev/null | head -n 50 | sed 's/^/    /' || true

  echo ""
  echo "  Checking interesting binaries for SUID/SGID permissions:"
  suspicious_list="nmap find awk perl python ruby gcc g++ tar unzip vim view less more rsync bash dash zsh pkexec"
  for name in $suspicious_list; do
    bin_path=$(command -v "$name" 2>/dev/null || true)
    if [ -n "$bin_path" ]; then
      if [ -u "$bin_path" ] || [ -g "$bin_path" ]; then
        ls -ld "$bin_path" | sed 's/^/    /' || true
      fi
    fi
  done
  echo ""
}

cron_checks() {
  section "Cron & scheduled tasks"
  echo "  System cron directories:"
  ls -la /etc/cron* 2>/dev/null | sed 's/^/    /' || true
  echo ""
  if [ -r /etc/crontab ]; then
    echo "  /etc/crontab:"
    sed -n '1,120p' /etc/crontab | sed 's/^/    /' || true
  fi
  echo ""
}

useful_binaries() {
  section "Potentially interesting binaries"
  for bin in gcc cc python perl ruby node go javac curl wget nc netcat socat nmap; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "    $bin -> $(command -v "$bin")"
    fi
  done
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
  echo -e "${GREEN}[+] Scan complete.${NC}"
}

main "$@"
