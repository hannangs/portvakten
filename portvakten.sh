#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.2.0"

# --- Default values ---
LOGFILE="/var/log/auth.log"   # Log file to analyse; override with -f/--file
THRESHOLD=5                   # Failed attempts before an IP is flagged; override with -t/--threshold
FOLLOW=0                      # Watch the log in real time when set to 1; enable with -w/--follow

# --- Help text ---
show_help() {
    cat <<HELP
Portvakten $VERSION - SSH brute-force detector

Usage: ./portvakten.sh [OPTIONS]

Options:
  -f, --file <path>         Log file to analyse (default: /var/log/auth.log)
  -t, --threshold <count>   Failed attempts before an alert (default: 5)
  -w, --follow              Watch the log in real time (tail -F); exit with Ctrl+C
  -v, --version             Show version and exit
  -h, --help                Show this help text and exit

Examples:
  ./portvakten.sh -f test-auth.log -t 5
  ./portvakten.sh -f /var/log/auth.log -t 5 --follow
HELP
}

# --- Parse command-line flags ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--file)
            # Check that a value follows before reading $2, otherwise shift 2
            # would loop forever on the last argument.
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            LOGFILE="$2"; shift 2
            ;;
        -t|--threshold)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            THRESHOLD="$2"; shift 2
            ;;
        -w|--follow)      FOLLOW=1; shift ;;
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

# It must also be readable; check this before follow mode so tail never
# silently waits on a file we cannot read.
if [ ! -r "$LOGFILE" ]; then
    echo "[ERROR] Log file is not readable: $LOGFILE" >&2
    exit 1
fi

# The threshold must be a positive integer between 1 and 999999999, otherwise
# the numeric comparison further down ([ "$count" -gt "$THRESHOLD" ]) breaks.
if ! [[ "$THRESHOLD" =~ ^[1-9][0-9]{0,8}$ ]]; then
    echo "[ERROR] Threshold must be a positive integer between 1 and 999999999: $THRESHOLD" >&2
    exit 1
fi

# --- Banner ---
echo "=================================================="
echo " PORTVAKTEN $VERSION - SSH Brute-Force Detector"
echo " Log file: $LOGFILE | Threshold: $THRESHOLD attempts"
echo "=================================================="
echo ""

# Extract the source IP from a failed-login log line.
# The pattern anchors to the real "from <IP> port" field and validates each
# IPv4 octet (0-255), so attacker-controlled text elsewhere in the line (e.g.
# an IP placed in the username field) cannot spoof the source. \K drops the
# "from " prefix and (?= port ) requires the following port field.
# Portvakten is IPv4-only by design. This is the log-injection guard.
extract_ip() {
    printf '%s\n' "$1" | grep -oP 'from \K(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}(?= port )'
}

# --- Analysis ---
if [ "$FOLLOW" -eq 1 ]; then
    # Real-time mode: watch the log for new lines and alert as IPs cross the
    # threshold. Counts are kept in memory for the lifetime of this process.
    declare -A COUNTS
    declare -A ALERTED

    # Exit cleanly on Ctrl+C (SIGINT) or when the pipeline is terminated (SIGTERM).
    # The trap prints a final newline/message so the prompt is not left mid-line.
    cleanup() {
        echo ""
        echo "[*] Monitoring stopped."
        exit 0
    }
    trap cleanup INT TERM

    echo "[*] Watching $LOGFILE for new failed logins (Ctrl+C to stop)..."
    echo ""

    # tail -n 0 -F follows the file by name (handles log rotation) and only
    # reads lines appended after we start. Process substitution keeps the while
    # loop in the current shell so COUNTS/ALERTED persist between lines.
    while IFS= read -r line; do
        # Keep only failed SSH login lines.
        [[ "$line" == *"Failed password"* ]] || continue

        ip=$(extract_ip "$line")
        [ -z "$ip" ] && continue

        # Increment the running count for this IP.
        count=$(( ${COUNTS["$ip"]:-0} + 1 ))
        COUNTS["$ip"]="$count"

        # Alert once per IP, at the moment it crosses the threshold.
        if [ "$count" -gt "$THRESHOLD" ] && [ -z "${ALERTED["$ip"]:-}" ]; then
            echo "[!] Suspected attacker: $ip  ($count failed attempts)"
            ALERTED["$ip"]=1
        fi
    done < <(tail -n 0 -F "$LOGFILE" 2>/dev/null)

    # If tail exits unexpectedly (e.g. file becomes unreadable), exit cleanly.
    cleanup
else
    # One-time mode (default): scan the whole file and report IPs that exceed
    # the threshold. This is the original v1.0 behaviour.
    # 1. grep "Failed password"      keep only failed SSH login lines
    # 2. extract_ip                  validate and take the IP after "from" (log-injection guard)
    # 3. sort | uniq -c | sort -rn   count attempts per IP, most frequent first
    grep "Failed password" "$LOGFILE" \
      | while IFS= read -r line; do
            extract_ip "$line"
        done \
      | sort | uniq -c | sort -rn \
      | while read -r count ip; do
            # Flag any IP with more failed attempts than the threshold.
            if [ "$count" -gt "$THRESHOLD" ]; then
                echo "[!] Suspected attacker: $ip  ($count failed attempts)"
            fi
        done

    echo ""
    echo "[*] Analysis complete."
fi
