#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.4.0"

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
# the numeric comparison in the analysis engine breaks.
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

# --- Analysis engine (single pass in awk) ---
# Both one-time and --follow mode feed lines through this one awk program, so
# their event selection and IP guard can never drift. awk reads the stream in a
# single process (no per-line subshell) and keeps its own per-IP counters, which
# in --follow mode persist for the lifetime of the process without any shell
# trick. All of the log-injection hardening lives here:
#
#   * Classify from sshd's own message only. match() finds the FIRST
#     "sshd[pid]: " or "sshd-session[pid]: " (leftmost), and we read the message
#     after it, so a crafted username, disconnect reason, or a planted
#     "sshd[...]: " or "sshd-session[...]: " cannot change the decision
#     (suppression guard).
#   * The disconnect test is anchored to the start of that message (^), so a
#     disconnect keyword planted in a username cannot flip the branch.
#   * pick_ip() takes the real "from <IP> port" field, validating each IPv4 octet
#     (0-255), and chooses it by line type: disconnect lines put the real source
#     FIRST (a reason can follow), username-bearing lines put it LAST (the
#     username precedes it). A planted "from <fake> port" is therefore ignored
#     (framing guard).
#
# One attempt = one matched auth-event line; successful logins are never counted.
AWK_ENGINE=$(cat <<'AWK'
# An octet is valid only if it is 0-255 with no leading zeros.
function valid_octet(o) {
    return (o ~ /^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/)
}

# Return sshd's real source IP from the message. Scan every "from <quad> port"
# left to right, keep only fully valid IPv4 ones, then return the first match for
# disconnect lines and the last match otherwise.
function pick_ip(msg, want_first,    rest, field, ip, a, first, last) {
    rest = msg; first = ""; last = ""
    while (match(rest, /from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ port/)) {
        field = substr(rest, RSTART, RLENGTH)
        ip = field; sub(/^from /, "", ip); sub(/ port$/, "", ip)
        split(ip, a, ".")
        if (valid_octet(a[1]) && valid_octet(a[2]) && valid_octet(a[3]) && valid_octet(a[4])) {
            if (first == "") first = ip
            last = ip
        }
        rest = substr(rest, RSTART + RLENGTH)
    }
    return (want_first ? first : last)
}

{
    # Take the message after sshd's own first "sshd[pid]: " prefix. Modern OpenSSH
    # logs per-connection work under "sshd-session[pid]: ", so accept that too.
    if (!match($0, /sshd(-session)?\[[0-9]+\]: /)) next
    msg = substr($0, RSTART + RLENGTH)

    # Successful logins are never counted as attempts.
    if (msg ~ /^Accepted password for / || msg ~ /^Accepted publickey for /) next

    # One matched auth-event line = one attempt.
    keep = 0
    if (msg ~ /^Failed password /)                      keep = 1
    else if (msg ~ /^Invalid user / && msg ~ / from /)  keep = 1
    else if (preauth && msg ~ /\[preauth\]/)            keep = 1
    if (!keep) next

    # Disconnect lines carry the real source first; username lines carry it last.
    # Require the "from " that sshd always writes before the source IP, so a
    # crafted reason planted after the keyword cannot flip the branch.
    disc = (msg ~ /^Received disconnect from / || msg ~ /^Disconnected from /)
    ip = pick_ip(msg, disc)
    if (ip == "") next

    counts[ip]++

    # --follow: alert once per IP, the moment it crosses the threshold.
    if (follow && counts[ip] > threshold && !(ip in alerted)) {
        printf "[!] Suspected attacker: %s  (%d attempts)\n", ip, counts[ip]
        fflush()
        alerted[ip] = 1
    }
}

END {
    # One-time: report flagged IPs, most frequent first, ties broken by IP so the
    # output is stable run to run (selection sort over the small flagged set).
    if (!follow) {
        n = 0
        for (ip in counts) if (counts[ip] > threshold) fip[++n] = ip
        for (i = 1; i <= n; i++) {
            max = i
            for (j = i + 1; j <= n; j++)
                if (counts[fip[j]] > counts[fip[max]] ||
                    (counts[fip[j]] == counts[fip[max]] && fip[j] < fip[max])) max = j
            t = fip[i]; fip[i] = fip[max]; fip[max] = t
        }
        for (i = 1; i <= n; i++)
            printf "[!] Suspected attacker: %s  (%d attempts)\n", fip[i], counts[fip[i]]
    }
}
AWK
)

# --- Analysis ---
if [ "$FOLLOW" -eq 1 ]; then
    # Follow the log through a process substitution so we keep tail's own PID and
    # can tear it down on exit. tail -n 0 -F follows the file by name (survives
    # log rotation) and reads only lines appended after we start.
    exec 3< <(tail -n 0 -F "$LOGFILE" 2>/dev/null)
    TAIL_PID=$!
    AWK_PID=""

    # Exit cleanly on Ctrl+C (SIGINT) or SIGTERM, leaving a tidy final line and
    # no stray tail/awk behind.
    cleanup() {
        kill "$TAIL_PID" ${AWK_PID:+"$AWK_PID"} 2>/dev/null
        echo ""
        echo "[*] Monitoring stopped."
        exit 0
    }
    trap cleanup INT TERM

    echo "[*] Watching $LOGFILE for new SSH auth events (Ctrl+C to stop)..."
    echo ""

    # mawk block-buffers piped input, so it would not process a slow tail -F
    # trickle in real time. "-W interactive" makes it read line by line. mawk
    # accepts the flag silently; gawk ignores it and prints an "unrecognized
    # option" warning, so only pass it when the probe produces no output at all.
    AWK_IOPT=()
    if [ -z "$(awk -W interactive 'BEGIN { exit }' </dev/null 2>&1)" ]; then
        AWK_IOPT=(-W interactive)
    fi

    # awk runs in the background and keeps the per-IP counters for the life of the
    # process, printing alerts live (fflush). The script then blocks in `wait`,
    # which lets the trap fire the instant a signal arrives; a foreground pipeline
    # would defer it until tail -F returned, which never happens. LC_ALL=C makes
    # awk treat the log as bytes, so odd bytes in an attacker-controlled username
    # cannot trigger a locale warning or change matching.
    LC_ALL=C awk "${AWK_IOPT[@]}" -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=1 "$AWK_ENGINE" <&3 &
    AWK_PID=$!

    # If tail exits on its own (e.g. the file becomes unreadable), awk reaches EOF
    # and wait returns; stop cleanly either way.
    wait "$AWK_PID"
    cleanup
else
    # One-time mode (default): scan the whole file and report IPs over the
    # threshold. LC_ALL=C keeps parsing byte-oriented (see the follow branch).
    LC_ALL=C awk -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=0 "$AWK_ENGINE" "$LOGFILE"
    echo ""
    echo "[*] Analysis complete."
fi
