#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.0.1"

# --- Default values ---
LOGFILE="/var/log/auth.log"   # Log file to analyse; override with -f/--file
THRESHOLD=5                   # Failed attempts before an IP is flagged; override with -t/--threshold

# --- Help text ---
show_help() {
    cat <<HELP
Portvakten $VERSION - SSH brute-force detector

Usage: ./portvakten.sh [OPTIONS]

Options:
  -f, --file <path>         Log file to analyse (default: /var/log/auth.log)
  -t, --threshold <count>   Failed attempts before an alert (default: 5)
  -v, --version             Show version and exit
  -h, --help                Show this help text and exit

Example:
  ./portvakten.sh -f test-auth.log -t 5
HELP
}

# --- Parse command-line flags ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file)        LOGFILE="$2"; shift 2 ;;
        -t|--threshold)   THRESHOLD="$2"; shift 2 ;;
        -v|--version)     echo "Portvakten $VERSION"; exit 0 ;;
        -h|--help)        show_help; exit 0 ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            echo "Run ./portvakten.sh --help for usage." >&2
            exit 1
            ;;
    esac
done

# --- Validate input ---
# The log file must exist before we try to analyse it.
if [ ! -f "$LOGFILE" ]; then
    echo "[ERROR] Log file not found: $LOGFILE" >&2
    exit 1
fi

# The threshold must be a positive integer, otherwise the numeric
# comparison further down ([ "$count" -gt "$THRESHOLD" ]) breaks.
if ! [[ "$THRESHOLD" =~ ^[0-9]+$ ]]; then
    echo "[ERROR] Threshold must be a positive integer: $THRESHOLD" >&2
    exit 1
fi

# --- Banner ---
echo "=================================================="
echo " PORTVAKTEN $VERSION - SSH Brute-Force Detector"
echo " Log file: $LOGFILE | Threshold: $THRESHOLD attempts"
echo "=================================================="
echo ""

# --- Analysis ---
# 1. grep "Failed password"      keep only failed SSH login lines
# 2. grep -oP 'from \K[0-9.]+'   extract the IP that comes after "from".
#    \K drops everything matched before it, so the IP is always read from a
#    fixed position in the line - not from attacker-controlled text elsewhere
#    (e.g. an IP placed in the username field). This is the log-injection guard.
# 3. sort | uniq -c | sort -rn   count attempts per IP, most frequent first
grep "Failed password" "$LOGFILE" \
  | grep -oP 'from \K[0-9.]+' \
  | sort | uniq -c | sort -rn \
  | while read -r count ip; do
        # Flag any IP with more failed attempts than the threshold.
        if [ "$count" -gt "$THRESHOLD" ]; then
            echo "[!] Suspected attacker: $ip  ($count failed attempts)"
        fi
    done

echo ""
echo "[*] Analysis complete."
