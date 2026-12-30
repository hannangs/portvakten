#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.6.0"

# --- Default values ---
LOGFILE="/var/log/auth.log"   # Log file to analyse; override with -f/--file
THRESHOLD=5                   # Matched auth-event lines before an IP is flagged; override with -t/--threshold
FOLLOW=0                      # Watch the log in real time when set to 1; enable with -w/--follow
INCLUDE_PREAUTH=0             # Also count [preauth] disconnect lines; enable with -p/--include-preauth
STATS=0                       # Print a statistics summary instead of the alert list; enable with -s/--stats (one-time only)
SKIP_PRIVATE=0                # Drop private/LAN source IPs (our own traffic); enable with --skip-private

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
  -s, --stats               Print a full report (one-time mode only): the flagged
                            attackers, plus totals, attack types and top usernames
      --skip-private        Ignore private/LAN source IPs, e.g. your own admin
                            traffic (IPv4 10.x, 172.16-31.x, 192.168.x, 127.x,
                            169.254.x; IPv6 ::1, fe80::/10, fc00::/7)
  -v, --version             Show version and exit
  -h, --help                Show this help text and exit

Counted by default: "Failed password" and "Invalid user ... from ..." lines.
With --include-preauth, "[preauth]" disconnect lines are counted too. One
attempt = one matched auth-event line; successful logins are never counted.

Examples:
  ./portvakten.sh -f test-auth.log -t 5
  ./portvakten.sh -f /var/log/auth.log -t 5 --follow
  ./portvakten.sh -f /var/log/auth.log -t 5 --include-preauth
  ./portvakten.sh -f /var/log/auth.log -t 5 -p --stats --skip-private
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
        -s|--stats)           STATS=1; shift ;;
        --skip-private)       SKIP_PRIVATE=1; shift ;;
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

# --stats summarises a whole log at once, so it only makes sense on a finite file,
# not on an endless --follow stream.
if [ "$STATS" -eq 1 ] && [ "$FOLLOW" -eq 1 ]; then
    echo "[ERROR] --stats cannot be combined with --follow." >&2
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

# A dotted quad with exactly four valid octets.
function valid_ipv4(ip,    o, n) {
    n = split(ip, o, ".")
    if (n != 4) return 0
    return (valid_octet(o[1]) && valid_octet(o[2]) && valid_octet(o[3]) && valid_octet(o[4]))
}

# Best-effort IPv6 validation: enough to identify a v6 source and reject garbage,
# not a full RFC 4291 parser. Hex groups (1-4 digits) separated by colons, at most
# one "::" compression, and either exactly eight groups or fewer with a "::". Zone
# ids (fe80::1%eth0) and IPv4-mapped forms (::ffff:1.2.3.4) are out of scope and
# are rejected, since internet attackers use plain global addresses.
function valid_ipv6(ip,    tmp, dc, g, n, i, ng) {
    if (ip !~ /^[0-9A-Fa-f:]+$/) return 0
    if (ip !~ /:/)              return 0
    if (ip ~ /:::/)             return 0
    # A single leading or trailing colon (not part of "::") is malformed.
    if (substr(ip, 1, 1) == ":" && substr(ip, 1, 2) != "::") return 0
    if (substr(ip, length(ip), 1) == ":" && substr(ip, length(ip) - 1, 1) != ":") return 0
    tmp = ip; dc = gsub(/::/, "@", tmp)
    if (dc > 1)                 return 0
    # Count only the non-empty hex groups; empties come from "::" and boundaries.
    n = split(ip, g, ":"); ng = 0
    for (i = 1; i <= n; i++) {
        if (g[i] == "") continue
        if (g[i] !~ /^[0-9A-Fa-f]{1,4}$/) return 0
        ng++
    }
    # Uncompressed needs exactly 8 groups; "::" stands in for one or more.
    if (dc == 0) return (ng == 8)
    return (ng <= 7)
}

# Validate an extracted source address as IPv4 or IPv6.
function valid_ip(a) {
    return (index(a, ":") > 0) ? valid_ipv6(a) : valid_ipv4(a)
}

# True for private, loopback and link-local addresses (IPv4 and IPv6). With
# --skip-private these sources are dropped, since a real external attacker is never
# on one; they are only ever our own LAN or admin traffic.
function is_private(ip,    a) {
    if (index(ip, ":") > 0) return is_private_v6(ip)
    split(ip, a, ".")
    if (a[1] == 10) return 1
    if (a[1] == 127) return 1
    if (a[1] == 169 && a[2] == 254) return 1
    if (a[1] == 192 && a[2] == 168) return 1
    if (a[1] == 172 && a[2] >= 16 && a[2] <= 31) return 1
    return 0
}

# IPv6 loopback (::1), link-local (fe80::/10) and unique-local (fc00::/7).
function is_private_v6(ip,    lo, first, g, n, i) {
    lo = tolower(ip)
    first = substr(lo, 1, index(lo, ":") - 1)
    # link-local fe80::/10: first group is a full 4-hex fe80..febf.
    if (first ~ /^fe[89ab][0-9a-f]$/)     return 1
    # unique-local fc00::/7: first group is a full 4-hex fc00..fdff.
    if (first ~ /^f[cd][0-9a-f][0-9a-f]$/) return 1
    # loopback ::1 in any spelling: ends in all-zero groups then a 1.
    if (lo !~ /(^|:)0*1$/) return 0
    n = split(lo, g, ":")
    for (i = 1; i < n; i++) if (g[i] != "" && g[i] !~ /^0+$/) return 0
    return 1
}

# Return sshd's real source IP from the message. Scan every "from <addr> port"
# left to right (addr is IPv4 or IPv6), keep only valid ones, then return the first
# match for disconnect lines and the last match otherwise. The candidate character
# set is hex digits, dots and colons, so a validated address is the only thing that
# can count; the first/last-by-line-type choice is the same log-injection guard as
# before.
function pick_ip(msg, want_first,    rest, field, addr, first, last) {
    rest = msg; first = ""; last = ""
    while (match(rest, /from [0-9A-Fa-f:.]+ port/)) {
        field = substr(rest, RSTART, RLENGTH)
        addr = field; sub(/^from /, "", addr); sub(/ port$/, "", addr)
        if (valid_ip(addr)) {
            if (first == "") first = addr
            last = addr
        }
        rest = substr(rest, RSTART + RLENGTH)
    }
    return (want_first ? first : last)
}

# Best-effort attempted username, counted once per guess. sshd can log one
# invalid-user guess across several lines (Invalid user, Failed password for
# invalid user, and a pre-auth disconnect), so to avoid weighting those guesses
# more heavily than valid-user ones we take the username from exactly one line:
#   * "Invalid user <u> from ..."         -> the invalid-user guess, counted here.
#   * "Failed password for <u> from ..."  -> only when <u> is a real account; the
#     "Failed password for invalid user ..." variant is skipped, because its paired
#     "Invalid user" line already counted that name.
# This also means username counting works where password auth is off (a hardened
# honeypot logs only the Invalid-user line, with no Failed-password line at all).
function extract_user(msg,    s, a, u) {
    if (msg ~ /^Failed password for invalid user /) {
        return ""
    } else if (msg ~ /^Failed password for /) {
        s = msg; sub(/^Failed password for /, "", s)
    } else if (msg ~ /^Invalid user /) {
        s = msg; sub(/^Invalid user /, "", s)
    } else {
        return ""
    }
    if (match(s, / from /)) s = substr(s, 1, RSTART - 1)
    split(s, a, " ")
    u = a[1]
    # The username is attacker-controlled and ends up printed to the terminal, so
    # neutralise any control bytes (they could carry escape sequences) for display.
    gsub(/[[:cntrl:]]/, "?", u)
    return u
}

{
    # Take the message after sshd's own first "sshd[pid]: " prefix. Modern OpenSSH
    # logs per-connection work under "sshd-session[pid]: ", so accept that too.
    if (!match($0, /sshd(-session)?\[[0-9]+\]: /)) next
    msg = substr($0, RSTART + RLENGTH)

    # Successful logins are never counted as attempts.
    if (msg ~ /^Accepted password for / || msg ~ /^Accepted publickey for /) next

    # One matched auth-event line = one attempt. Record its type for the stats.
    keep = 0; etype = ""
    if (msg ~ /^Failed password /)                      { keep = 1; etype = "failed" }
    else if (msg ~ /^Invalid user / && msg ~ / from /)  { keep = 1; etype = "invalid" }
    else if (preauth && msg ~ /\[preauth\]/)            { keep = 1; etype = "preauth" }
    if (!keep) next

    # Disconnect lines carry the real source first; username lines carry it last.
    # Require the "from " that sshd always writes before the source IP, so a
    # crafted reason planted after the keyword cannot flip the branch.
    disc = (msg ~ /^Received disconnect from / || msg ~ /^Disconnected from /)
    ip = pick_ip(msg, disc)
    if (ip == "") next

    # With --skip-private, drop LAN/loopback/link-local sources (our own traffic),
    # so they never count toward detection or the stats.
    if (skip_private && is_private(ip)) next

    counts[ip]++

    # Stats aggregates, only built when a report is requested.
    if (stats) {
        total++
        if (etype == "failed")       type_failed++
        else if (etype == "invalid") type_invalid++
        else                         type_preauth++
        u = extract_user(msg)
        if (u != "") users[u]++
    }

    # --follow: alert once per IP, the moment it crosses the threshold.
    if (follow && counts[ip] > threshold && !(ip in alerted)) {
        printf "[!] Suspected attacker: %s  (%d attempts)\n", ip, counts[ip]
        fflush()
        alerted[ip] = 1
    }
}

# Fill the global fip[1..nf] with the flagged IPs, most frequent first and ties
# broken by IP so the output is stable run to run. Returns the count.
function rank_flagged(    ip, i, j, max, t) {
    nf = 0
    for (ip in counts) if (counts[ip] > threshold) fip[++nf] = ip
    for (i = 1; i <= nf; i++) {
        max = i
        for (j = i + 1; j <= nf; j++)
            if (counts[fip[j]] > counts[fip[max]] ||
                (counts[fip[j]] == counts[fip[max]] && fip[j] < fip[max])) max = j
        t = fip[i]; fip[i] = fip[max]; fip[max] = t
    }
    return nf
}

END {
    if (stats) {
        # --- Statistics report (one-time mode only) ---
        n = rank_flagged()
        print "[*] Suspected attackers (over threshold):"
        if (n == 0) print "    (none)"
        else for (i = 1; i <= n; i++)
            printf "[!] %s  (%d attempts)\n", fip[i], counts[fip[i]]

        uniq = 0
        for (ip in counts) uniq++
        print ""
        print "[*] Summary:"
        printf "    Total attempts:      %d\n", total
        printf "    Unique source IPs:   %d\n", uniq
        printf "    Over threshold:      %d\n", n

        print ""
        print "[*] Attack types:"
        printf "    Failed password:     %d\n", type_failed
        printf "    Invalid user:        %d\n", type_invalid
        printf "    Pre-auth probes:     %d\n", type_preauth

        print ""
        print "[*] Top usernames tried:"
        un = 0
        for (u in users) uname[++un] = u
        if (un == 0) {
            print "    (none)"
        } else {
            topn = 15; if (un < topn) topn = un
            for (i = 1; i <= topn; i++) {
                max = i
                for (j = i + 1; j <= un; j++)
                    if (users[uname[j]] > users[uname[max]] ||
                        (users[uname[j]] == users[uname[max]] && uname[j] < uname[max])) max = j
                t = uname[i]; uname[i] = uname[max]; uname[max] = t
                printf "    %5d  %s\n", users[uname[i]], uname[i]
            }
        }
    } else if (!follow) {
        # One-time default: just the flagged IPs, most frequent first.
        n = rank_flagged()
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
    LC_ALL=C awk "${AWK_IOPT[@]}" -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=1 -v stats=0 -v skip_private="$SKIP_PRIVATE" "$AWK_ENGINE" <&3 &
    AWK_PID=$!

    # If tail exits on its own (e.g. the file becomes unreadable), awk reaches EOF
    # and wait returns; stop cleanly either way.
    wait "$AWK_PID"
    cleanup
else
    # One-time mode (default): scan the whole file and report IPs over the
    # threshold. LC_ALL=C keeps parsing byte-oriented (see the follow branch).
    LC_ALL=C awk -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=0 -v stats="$STATS" -v skip_private="$SKIP_PRIVATE" "$AWK_ENGINE" "$LOGFILE"
    echo ""
    echo "[*] Analysis complete."
fi
