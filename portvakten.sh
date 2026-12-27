#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.3.1"

# --- Default values ---
LOGFILE="/var/log/auth.log"   # Log file to analyse; override with -f/--file
THRESHOLD=5                   # Matched auth-event lines before an IP is flagged; override with -t/--threshold
FOLLOW=0                      # Watch the log in real time when set to 1; enable with -w/--follow
INCLUDE_PREAUTH=0             # Also count [preauth] disconnect lines; enable with -p/--include-preauth

# --- Help text ---
show_help() {
    cat <<HELP
Portvakten $VERSION - SSH brute-force detector

Usage: ./portvakten.sh [OPTIONS]

Options:
  -f, --file <path>         Log file to analyse (default: /var/log/auth.log)
  -t, --threshold <count>   Matched auth-event lines before an alert (default: 5)
  -w, --follow              Watch the log in real time (tail -F); exit with Ctrl+C
  -p, --include-preauth     Also count [preauth] disconnect lines (noisy; default: off)
  -v, --version             Show version and exit
  -h, --help                Show this help text and exit

Counted by default: "Failed password" and "Invalid user ... from ..." lines.
With --include-preauth, "[preauth]" disconnect lines are counted too. One
attempt = one matched auth-event line; successful logins are never counted.

Examples:
  ./portvakten.sh -f test-auth.log -t 5
  ./portvakten.sh -f /var/log/auth.log -t 5 --follow
  ./portvakten.sh -f /var/log/auth.log -t 5 --include-preauth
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
        -w|--follow)          FOLLOW=1; shift ;;
        -p|--include-preauth) INCLUDE_PREAUTH=1; shift ;;
        -v|--version)         echo "Portvakten $VERSION"; exit 0 ;;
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

# Shared predicate for SSH auth-event lines, used by both one-time and --follow
# modes so their event selection cannot drift. One attempt = one matched
# auth-event line; per-connection/PID de-duplication is out of scope.
is_ssh_auth_event() {
    local line="$1" msg

    # Classify by sshd's own message only: strip the syslog prefix up to and
    # including the first "sshd[pid]: ". Otherwise attacker-controlled text (a
    # username, a disconnect reason) could change the classification, e.g. an
    # "Accepted ..." placed in a username could suppress a real Failed-password
    # attempt from being counted.
    msg=${line#*sshd\[}; msg=${msg#*]: }

    # Successful logins are never counted as attempts.
    [[ "$msg" == "Accepted password for "* || "$msg" == "Accepted publickey for "* ]] && return 1

    if [[ "$msg" == "Failed password "* ]]; then
        return 0
    fi
    if [[ "$msg" == "Invalid user "* && "$msg" == *" from "* ]]; then
        return 0
    fi
    # Pre-auth disconnects are optional because they are noisy (see README).
    if [ "$INCLUDE_PREAUTH" -eq 1 ] && [[ "$msg" == *"[preauth]"* ]]; then
        return 0
    fi
    return 1
}

# Extract the source IP from an SSH auth log line.
# grep -oP pulls every "from <IP> port" field, validating each IPv4 octet (0-255).
# A line can hold more than one: attacker-controlled text (a username, or a
# [preauth] disconnect reason) may carry a crafted "from <IP> port". sshd's real
# field sits at a fixed position relative to the event text, so we pick by line
# type: disconnect lines put the real source FIRST (a reason can follow it),
# username-bearing lines put it LAST (the username precedes it). This keeps sshd's
# own IP and ignores a planted one, using bash parameter expansion (no extra
# subprocess). \K drops the "from " prefix, (?= port ) requires the port field.
# Portvakten is IPv4-only by design. This is the log-injection guard.
extract_ip() {
    local ips msg
    ips=$(printf '%s\n' "$1" | grep -oP 'from \K(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}(?= port )')
    [ -z "$ips" ] && return
    # Decide by the real message only: strip the syslog prefix up to and
    # including the first "sshd[pid]: ". A fake "sshd[...]: " or a disconnect
    # keyword planted later in an attacker-controlled username therefore cannot
    # flip the branch. Disconnect lines put the real source first; username
    # lines put it last.
    msg=${1#*sshd\[}; msg=${msg#*]: }
    if [[ "$msg" == "Received disconnect from "* || "$msg" == "Disconnected from "* ]]; then
        printf '%s\n' "${ips%%$'\n'*}"   # real source is first on disconnect lines
    else
        printf '%s\n' "${ips##*$'\n'}"   # real source is last on username lines
    fi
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

    echo "[*] Watching $LOGFILE for new SSH auth events (Ctrl+C to stop)..."
    echo ""

    # tail -n 0 -F follows the file by name (handles log rotation) and only
    # reads lines appended after we start. Process substitution keeps the while
    # loop in the current shell so COUNTS/ALERTED persist between lines.
    while IFS= read -r line; do
        # Use the same event predicate as one-time mode; one matched line = one attempt.
        is_ssh_auth_event "$line" || continue

        ip=$(extract_ip "$line")
        [ -z "$ip" ] && continue

        # Increment the running count for this IP.
        count=$(( ${COUNTS["$ip"]:-0} + 1 ))
        COUNTS["$ip"]="$count"

        # Alert once per IP, at the moment it crosses the threshold.
        if [ "$count" -gt "$THRESHOLD" ] && [ -z "${ALERTED["$ip"]:-}" ]; then
            echo "[!] Suspected attacker: $ip  ($count attempts)"
            ALERTED["$ip"]=1
        fi
    done < <(tail -n 0 -F "$LOGFILE" 2>/dev/null)

    # If tail exits unexpectedly (e.g. file becomes unreadable), exit cleanly.
    cleanup
else
    # One-time mode (default): scan the whole file and report IPs that exceed
    # the threshold, using the same predicate and IP guard as --follow mode.
    # 1. is_ssh_auth_event           keep only counted SSH auth-event lines
    # 2. extract_ip                  validate and take the IP after "from" (log-injection guard)
    # 3. sort | uniq -c | sort -rn   count attempts per IP, most frequent first
    while IFS= read -r line || [ -n "$line" ]; do
        is_ssh_auth_event "$line" || continue
        extract_ip "$line"
    done < "$LOGFILE" \
      | sort | uniq -c | sort -rn \
      | while read -r count ip; do
            # Flag any IP with more matched attempts than the threshold.
            if [ "$count" -gt "$THRESHOLD" ]; then
                echo "[!] Suspected attacker: $ip  ($count attempts)"
            fi
        done

    echo ""
    echo "[*] Analysis complete."
fi
