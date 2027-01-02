#!/bin/bash
#
# Portvakten - SSH brute-force detector
# Reads a log file, counts failed SSH logins per IP address,
# and flags the IP addresses that exceed a given threshold.
#
# Author: Hannangs

VERSION="1.12.0"

# --- Default values ---
LOGFILE="/var/log/auth.log"   # Log file to analyse; override with -f/--file
THRESHOLD=5                   # Matched auth-event lines before an IP is flagged; override with -t/--threshold
FOLLOW=0                      # Watch the log in real time when set to 1; enable with -w/--follow
INCLUDE_PREAUTH=0             # Also count [preauth] disconnect lines; enable with -p/--include-preauth
STATS=0                       # Print a statistics summary instead of the alert list; enable with -s/--stats (one-time only)
SKIP_PRIVATE=0                # Drop private/LAN source IPs (our own traffic); enable with --skip-private
SKIP_PREFIX=""                # Drop source IPs inside this IPv4/IPv6 CIDR; set with --skip-prefix <cidr>
SKIP_PREFIX_SET=0             # Whether --skip-prefix was given, so an empty value is an error, not "unset"
FORMAT="text"                 # Output format: text (default), csv, tsv or json; set with --format
ENRICH=0                      # Look up flagged IPs on AbuseIPDB; enable with --enrich (one-time, needs a key)
WINDOW=0                      # Sliding-window minutes for detection; 0 = cumulative; set with --window <minutes>
WINDOW_SET=0                  # Whether --window was given, so an explicit 0 is an error, not "unset"

# --- Help text ---
show_help() {
    cat <<HELP
Portvakten $VERSION - SSH brute-force detector

Usage: ./portvakten.sh [OPTIONS]

Options:
  -f, --file <path>         Log file to analyse (default: /var/log/auth.log)
  -t, --threshold <count>   Matched auth-event lines before an alert (default: 5)
      --window <minutes>    Flag an IP for more than <threshold> events within this many
                            minutes (sliding window), instead of counting cumulatively.
                            Needs ISO 8601 timestamps in the log. Off by default.
  -w, --follow              Watch the log in real time (tail -F); exit with Ctrl+C
  -p, --include-preauth     Also count [preauth] disconnect lines (noisy; default: off)
  -s, --stats               Print a full report (one-time mode only): the flagged
                            attackers, plus totals, attack types and top usernames
      --skip-private        Ignore private/LAN source IPs, e.g. your own admin
                            traffic (IPv4 10.x, 172.16-31.x, 192.168.x, 127.x,
                            169.254.x; IPv6 ::1, fe80::/10, fc00::/7)
      --skip-prefix <cidr>  Ignore source IPs inside a CIDR you specify, e.g. your
                            own home IPv6 /64 whose global addresses --skip-private
                            cannot know are yours (example: 2001:db8:abcd:1234::/64)
      --format <fmt>        Output format: text (default), csv, tsv or json. The
                            structured formats print one record per source IP
                            (ip, attempts, failed, invalid, preauth, flagged) to
                            stdout with no banner, for export into a spreadsheet,
                            SIEM or map. One-time only (not with --follow).
      --enrich              Look up each flagged IP on AbuseIPDB and add its abuse
                            score, report count and country to the report and the
                            json/csv/tsv export. With --stats or --format json it also
                            adds a breakdown of attempts by country. One-time only.
                            Needs jq and an API key in the ABUSEIPDB_API_KEY
                            environment variable; the flagged IPs are sent to AbuseIPDB.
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
  ./portvakten.sh -f /var/log/auth.log -t 5 --skip-prefix 2001:db8:abcd:1234::/64
  ./portvakten.sh -f /var/log/auth.log -t 5 --format csv > attackers.csv
  ./portvakten.sh -f /var/log/auth.log -t 5 --format json > attackers.json
  ABUSEIPDB_API_KEY=... ./portvakten.sh -f /var/log/auth.log -t 5 -p --stats --enrich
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
        --skip-prefix)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            SKIP_PREFIX="$2"; SKIP_PREFIX_SET=1; shift 2
            ;;
        --format)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            FORMAT="$2"; shift 2
            ;;
        --enrich)             ENRICH=1; shift ;;
        --window)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            WINDOW="$2"; WINDOW_SET=1; shift 2
            ;;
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

# --window, when given, must be a positive integer number of minutes. An explicit 0 (or
# anything non-numeric) is an error; omit --window entirely for cumulative counting.
# WINDOW_SET, not a "$WINDOW" != 0 test, gates this so "--window 0" cannot slip through.
if [ "$WINDOW_SET" -eq 1 ] && ! [[ "$WINDOW" =~ ^[1-9][0-9]{0,8}$ ]]; then
    echo "[ERROR] --window must be a positive integer number of minutes (omit it for cumulative): $WINDOW" >&2
    exit 1
fi

# Traditional BSD syslog timestamps ("Jan  2 10:00:01") carry no year, so --window infers
# one: the host's current year, with a date more than a day ahead of now read as last
# year's (a log that spans New Year). PV_SYSLOG_YEAR / PV_NOW_EPOCH let the tests pin these
# so windowed results never depend on the day the tests happen to run.
SYSLOG_YEAR="${PV_SYSLOG_YEAR:-$(date +%Y)}"
NOW_EPOCH="${PV_NOW_EPOCH:-$(date +%s)}"

# --stats summarises a whole log at once, so it only makes sense on a finite file,
# not on an endless --follow stream.
if [ "$STATS" -eq 1 ] && [ "$FOLLOW" -eq 1 ]; then
    echo "[ERROR] --stats cannot be combined with --follow." >&2
    exit 1
fi

# The output format must be one we know how to emit.
case "$FORMAT" in
    text|csv|tsv|json) ;;
    *)
        echo "[ERROR] --format must be one of: text, csv, tsv, json (got: $FORMAT)" >&2
        exit 1
        ;;
esac

# A structured export summarises a whole log at once, so like --stats it only makes
# sense on a finite file, not on an endless --follow stream.
if [ "$FORMAT" != "text" ] && [ "$FOLLOW" -eq 1 ]; then
    echo "[ERROR] --format $FORMAT cannot be combined with --follow (export is one-time)." >&2
    exit 1
fi

# --enrich looks up the final flagged set after the analysis, so it is one-time, and
# it needs jq (to parse AbuseIPDB's JSON) plus, on the real network path, curl and an
# API key. PV_ABUSE_FETCH overrides the network call (used by the tests) and then no
# curl or key is needed. The key comes only from the environment, never a flag or file.
if [ "$ENRICH" -eq 1 ]; then
    if [ "$FOLLOW" -eq 1 ]; then
        echo "[ERROR] --enrich cannot be combined with --follow (enrichment is one-time)." >&2
        exit 1
    fi
    if ! command -v jq >/dev/null 2>&1; then
        echo "[ERROR] --enrich requires jq to parse AbuseIPDB responses (install: apt install jq)." >&2
        exit 1
    fi
    if [ -z "${PV_ABUSE_FETCH:-}" ]; then
        if ! command -v curl >/dev/null 2>&1; then
            echo "[ERROR] --enrich requires curl for AbuseIPDB lookups." >&2
            exit 1
        fi
        if [ -z "${ABUSEIPDB_API_KEY:-}" ]; then
            echo "[ERROR] --enrich needs an AbuseIPDB API key in the ABUSEIPDB_API_KEY environment variable." >&2
            exit 1
        fi
    fi
fi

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

# --- CIDR prefix matching (for --skip-prefix) ---
# A decimal value to a fixed-width binary string, high bit first.
function num_to_bits(val, width,    b, j) {
    b = ""
    for (j = width - 1; j >= 0; j--) b = b (int(val / (2 ^ j)) % 2)
    return b
}

# A hex group (1-4 digits) to its numeric value, or -1 if it is not hex.
function hex_to_num(h,    n, i, d) {
    h = tolower(h); n = 0
    for (i = 1; i <= length(h); i++) {
        d = index("0123456789abcdef", substr(h, i, 1)) - 1
        if (d < 0) return -1
        n = n * 16 + d
    }
    return n
}

# An IPv4 address to a 32-bit binary string, or "" if it is not a valid dotted quad.
function v4_to_bits(ip,    o, n, i, bits) {
    n = split(ip, o, ".")
    if (n != 4) return ""
    bits = ""
    for (i = 1; i <= 4; i++) {
        if (!valid_octet(o[i])) return ""
        bits = bits num_to_bits(o[i] + 0, 8)
    }
    return bits
}

# An IPv6 address to a 128-bit binary string, or "" if invalid. A single "::" is
# expanded to the right number of zero groups, so every address becomes eight
# 16-bit groups before being turned into bits.
function v6_to_bits(ip,    lo, pos, before, after, bg, ag, nb, na, miss, groups, i, val, bits) {
    lo = tolower(ip)
    if (!valid_ipv6(lo)) return ""
    pos = index(lo, "::")
    if (pos > 0) {
        before = substr(lo, 1, pos - 1)
        after  = substr(lo, pos + 2)
        nb = (before == "") ? 0 : split(before, bg, ":")
        na = (after  == "") ? 0 : split(after,  ag, ":")
        miss = 8 - nb - na
        if (miss < 1) return ""
        for (i = 1; i <= nb; i++)   groups[i] = bg[i]
        for (i = 1; i <= miss; i++) groups[nb + i] = "0"
        for (i = 1; i <= na; i++)   groups[nb + miss + i] = ag[i]
    } else {
        if (split(lo, bg, ":") != 8) return ""
        for (i = 1; i <= 8; i++) groups[i] = bg[i]
    }
    bits = ""
    for (i = 1; i <= 8; i++) {
        if (groups[i] == "") return ""
        val = hex_to_num(groups[i])
        if (val < 0) return ""
        bits = bits num_to_bits(val, 16)
    }
    return bits
}

# Validate a CIDR string ("<ipv4>/0-32" or "<ipv6>/0-128") for --skip-prefix.
function valid_cidr(cidr,    slash, net, plen, maxlen, bits) {
    slash = index(cidr, "/")
    if (slash == 0) return 0
    net  = substr(cidr, 1, slash - 1)
    plen = substr(cidr, slash + 1)
    if (net == "" || plen !~ /^[0-9]+$/) return 0
    if (index(net, ":") > 0) { maxlen = 128; bits = v6_to_bits(net) }
    else                     { maxlen = 32;  bits = v4_to_bits(net) }
    if (bits == "") return 0
    return ((plen + 0) <= maxlen)
}

# True if ip falls inside the prefix precomputed in BEGIN (pfx_bits/pfx_len/pfx_v6).
# Families must match; an unparseable prefix or address matches nothing, so a bad
# filter can never silently drop a real attacker.
function in_prefix(ip,    ipbits) {
    if (pfx_bits == "") return 0
    if (pfx_v6) {
        if (index(ip, ":") == 0) return 0
        ipbits = v6_to_bits(ip)
    } else {
        if (index(ip, ":") > 0) return 0
        ipbits = v4_to_bits(ip)
    }
    if (ipbits == "") return 0
    if (pfx_len == 0) return 1
    return (substr(ipbits, 1, pfx_len) == substr(pfx_bits, 1, pfx_len))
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

BEGIN {
    # --skip-prefix validation pass (check_prefix=1): check the CIDR and exit,
    # reading no input and printing nothing on success. This is the one source of
    # truth for the filter's address parsing, shared with the live filter below.
    if (check_prefix) {
        if (!valid_cidr(skip_prefix)) {
            printf "[ERROR] Invalid --skip-prefix value (expected an IPv4 or IPv6 CIDR like 192.0.2.0/24 or 2001:db8::/64): %s\n", skip_prefix > "/dev/stderr"
            exit 1
        }
        exit 0
    }
    # Precompute the prefix once (family, network bits, length) for in_prefix().
    if (skip_prefix != "") {
        pfx_slash = index(skip_prefix, "/")
        pfx_net   = substr(skip_prefix, 1, pfx_slash - 1)
        pfx_len   = substr(skip_prefix, pfx_slash + 1) + 0
        if (index(pfx_net, ":") > 0) { pfx_v6 = 1; pfx_bits = v6_to_bits(pfx_net) }
        else                         { pfx_v6 = 0; pfx_bits = v4_to_bits(pfx_net) }
    }
    # structured = a machine-readable export (csv/tsv/json); agg = whether to build
    # the global aggregates (needed by --stats and by every structured export).
    structured = (fmt == "csv" || fmt == "tsv" || fmt == "json")
    agg = (stats || structured)
    # --window <minutes>: flag an IP for more than `threshold` events within win_secs.
    win_secs = window * 60
    # Month-name lookup so event_epoch() can read traditional BSD syslog timestamps.
    if (window > 0) {
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mname, " ")
        for (mni = 1; mni <= 12; mni++) month_num[mname[mni]] = mni
    }
    # json_escape needs each byte's numeric value to escape C0 control characters.
    # Under LC_ALL=C, sprintf("%c", n) is the single byte n, so this maps byte->value.
    if (fmt == "json") for (oi = 1; oi <= 255; oi++) ord[sprintf("%c", oi)] = oi
    # --enrich: the shell looked up each flagged IP on AbuseIPDB and wrote a
    # tab-separated "ip<TAB>score<TAB>reports<TAB>country" table; read it here. A
    # score of "?" marks a lookup that failed (shown as unknown, null in json).
    if (enrich && repfile != "") {
        while ((getline rl < repfile) > 0) {
            if (split(rl, rp, "\t") >= 4) {
                rep_has[rp[1]] = 1
                rep_score[rp[1]] = rp[2]
                rep_reports[rp[1]] = rp[3]
                rep_country[rp[1]] = rp[4]
            }
        }
        close(repfile)
    }
}

# --- Time-windowed detection (--window) ---
# Days since 1970-01-01 for a proleptic-Gregorian date (Howard Hinnant's algorithm),
# integer-only so it behaves identically on gawk and mawk (no mktime/strftime needed).
function days_from_civil(y, m, d,    era, yoe, doy, doe) {
    if (m <= 2) y -= 1
    era = int((y >= 0 ? y : y - 399) / 400)
    yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy
    return era * 146097 + doe - 719468
}
# Parse an ISO 8601 / RFC 3339 timestamp (the leading field of a syslog line) to epoch
# seconds, or -1 if it does not match. Handles a trailing Z or +/-HH:MM offset and an
# optional fractional second. Only the date and time down to the second are used.
function parse_iso8601(s,    y, mo, d, hh, mi, ss, rest, sign, oh, om, off) {
    if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]/)
        return -1
    y  = substr(s, 1, 4)  + 0
    mo = substr(s, 6, 2)  + 0
    d  = substr(s, 9, 2)  + 0
    hh = substr(s, 12, 2) + 0
    mi = substr(s, 15, 2) + 0
    ss = substr(s, 18, 2) + 0
    rest = substr(s, 20)
    sub(/^\.[0-9]+/, "", rest)   # drop any fractional seconds
    off = 0
    if (rest ~ /^[+-][0-9][0-9]:?[0-9][0-9]/) {
        sign = (substr(rest, 1, 1) == "-") ? -1 : 1
        oh = substr(rest, 2, 2) + 0
        om = substr(rest, (substr(rest, 4, 1) == ":") ? 5 : 4, 2) + 0
        off = sign * (oh * 3600 + om * 60)
    }
    return days_from_civil(y, mo, d) * 86400 + hh * 3600 + mi * 60 + ss - off
}
# Parse a traditional BSD syslog timestamp ("Mon D HH:MM:SS", e.g. "Jan  2 10:00:01"),
# which awk splits into the first three whitespace fields, to epoch seconds, or -1 if it
# does not match. This format carries no year, so it is taken from syslog_year (the host's
# current year, which the tests pin via PV_SYSLOG_YEAR); a date that would land more than a
# day in the future is read as last year's, which handles a log that spans New Year. It
# carries no timezone either, so the value is the local wall clock taken as-is; window
# spans are differences between such values, so a consistent offset cancels out.
function parse_syslog(mon, day, tm,    m, d, hh, mi, ss, yr, ep) {
    if (!(mon in month_num)) return -1
    if (day !~ /^[0-9][0-9]?$/) return -1
    if (tm  !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) return -1
    m = month_num[mon]; d = day + 0
    hh = substr(tm, 1, 2) + 0; mi = substr(tm, 4, 2) + 0; ss = substr(tm, 7, 2) + 0
    yr = syslog_year + 0
    ep = days_from_civil(yr, m, d) * 86400 + hh * 3600 + mi * 60 + ss
    if (now_epoch + 0 > 0 && ep > now_epoch + 86400)
        ep = days_from_civil(yr - 1, m, d) * 86400 + hh * 3600 + mi * 60 + ss
    return ep
}
# Read the event time from the start of the line, auto-detecting the two formats sshd logs
# appear with: ISO 8601 (one field, "2027-01-02T10:00:01+01:00", modern rsyslog) or
# traditional BSD syslog (three fields, "Jan  2 10:00:01"). Returns -1 on neither.
function event_epoch() {
    if ($1 ~ /^[0-9][0-9][0-9][0-9]-/) return parse_iso8601($1)
    if ($1 in month_num)               return parse_syslog($1, $2, $3)
    return -1
}
# Record an event for windowed detection: push its timestamp into the IP's ring of the
# last (threshold+1) timestamps, and latch wflagged[ip] when that many events fall inside
# the window. O(1) per event, at most (threshold+1) timestamps per IP. Assumes the log is
# in chronological order (auth.log and --follow both are).
function window_mark(ip, t,    w, oldest) {
    w = threshold + 1
    tbuf[ip, wn[ip] % w] = t
    wn[ip]++
    wlast[ip] = t
    if (wn[ip] >= w) {
        oldest = tbuf[ip, wn[ip] % w]
        if (t - oldest <= win_secs) wflagged[ip] = 1
    }
}
# Whether an IP counts as flagged: by the window when --window is set, else cumulatively.
function is_flagged(ip) {
    return (window > 0) ? (ip in wflagged) : (counts[ip] > threshold)
}
# --follow bounded memory: drop IPs with no event in the last window so a long run stays
# flat. Collect stale keys first, then delete, to avoid mutating the array while iterating.
function window_sweep(now,    ip, k, w, stale, ns, i) {
    w = threshold + 1
    ns = 0
    for (ip in wlast) if (now - wlast[ip] > win_secs) stale[++ns] = ip
    for (i = 1; i <= ns; i++) {
        ip = stale[i]
        for (k = 0; k < w; k++) delete tbuf[ip, k]
        delete wlast[ip]; delete wn[ip]; delete wflagged[ip]
        delete counts[ip]; delete alerted[ip]
    }
}

# The AbuseIPDB annotation for a flagged IP in the text report, or "" when enrichment
# is off or the IP was not looked up.
function rep_suffix(ip) {
    if (!enrich || !(ip in rep_has)) return ""
    if (rep_score[ip] == "?") return "  [abuse: lookup failed]"
    return sprintf("  [abuse %s%%, %s reports, %s]", rep_score[ip], rep_reports[ip],
                   (rep_country[ip] == "" ? "??" : rep_country[ip]))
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

    # With --skip-prefix, drop sources inside the operator's own CIDR (e.g. the
    # home IPv6 /64), which --skip-private cannot recognise as local because its
    # addresses are globally routable, not RFC1918/link-local.
    if (skip_prefix != "" && in_prefix(ip)) next

    counts[ip]++

    # --window: record the event time for sliding-window detection. A line whose
    # timestamp we cannot parse still counts cumulatively but is skipped for windowing.
    if (window > 0) {
        evts = event_epoch()
        if (evts >= 0) {
            window_mark(ip, evts)
            now_t = evts
        }
    }

    # Aggregates: --stats and the structured exports both need the global totals and
    # the attack-type breakdown; the structured exports also keep per-IP type counts.
    if (agg) {
        total++
        if (etype == "failed")       type_failed++
        else if (etype == "invalid") type_invalid++
        else                         type_preauth++
    }
    if (structured) {
        if (etype == "failed")       ipf[ip]++
        else if (etype == "invalid") ipi[ip]++
        else                         ipp[ip]++
    }
    # Top-username counting is only for the --stats text report, so skip it when a
    # structured export is in effect (that path wins in END and never uses users[]).
    if (stats && !structured) {
        u = extract_user(msg)
        if (u != "") users[u]++
    }

    # --follow: alert once per IP, the moment it crosses the threshold (cumulatively, or
    # within the window when --window is set).
    if (follow && is_flagged(ip) && !(ip in alerted)) {
        printf "[!] Suspected attacker: %s  (%d attempts)\n", ip, counts[ip]
        fflush()
        alerted[ip] = 1
    }

    # --follow + --window: bounded memory. Every so often, drop IPs with no event in the
    # last window so a long run stays flat. One-time mode ends, so it needs no sweep.
    if (follow && window > 0) {
        nev++
        if (nev % 1000 == 0) window_sweep(now_t)
    }
}

# Fill the global fip[1..nf] with the flagged IPs, most frequent first and ties
# broken by IP so the output is stable run to run. Returns the count.
function rank_flagged(    ip, i, j, max, t) {
    nf = 0
    for (ip in counts) if (is_flagged(ip)) fip[++nf] = ip
    for (i = 1; i <= nf; i++) {
        max = i
        for (j = i + 1; j <= nf; j++)
            if (counts[fip[j]] > counts[fip[max]] ||
                (counts[fip[j]] == counts[fip[max]] && fip[j] < fip[max])) max = j
        t = fip[i]; fip[i] = fip[max]; fip[max] = t
    }
    return nf
}

# Count unique source IPs, and those over the threshold (for the json summary).
function uniq_count(    ip, c) { c = 0; for (ip in counts) c++; return c }
function over_count(    ip, c) { c = 0; for (ip in counts) if (is_flagged(ip)) c++; return c }

# AbuseIPDB fields for one IP as a JSON fragment (leading comma) or csv/tsv cells
# (leading sep); "" when enrichment is off. A not-looked-up or failed IP is null/blank.
function rep_json(ip) {
    if (!enrich) return ""
    if ((ip in rep_has) && rep_score[ip] != "?")
        return sprintf(", \"abuse_score\": %d, \"abuse_reports\": %d, \"abuse_country\": %s",
                       rep_score[ip], rep_reports[ip],
                       (rep_country[ip] == "" ? "null" : "\"" json_escape(rep_country[ip]) "\""))
    return ", \"abuse_score\": null, \"abuse_reports\": null, \"abuse_country\": null"
}
function rep_cells(ip, sep,    sc, rc, cc) {
    if (!enrich) return ""
    if ((ip in rep_has) && rep_score[ip] != "?") { sc = rep_score[ip]; rc = rep_reports[ip]; cc = rep_country[ip] }
    return sep sc sep rc sep cc
}

# Escape a string for embedding in a JSON double-quoted value, per RFC 8259: the two
# mandatory escapes (\ and "), the short escapes for the common control characters, and
# \u00xx for every other C0 control byte (0x00-0x1F), which JSON forbids raw. Source IPs
# are already validated to a safe character set; this mainly guards the log file path.
# Known limitation: a non-UTF-8 byte in the path (e.g. 0xff) is passed through, so the
# path should be valid UTF-8 for the output to be valid JSON interchange.
function json_escape(s,    out, i, n, c, v) {
    out = ""; n = length(s)
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if      (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c == "\n") out = out "\\n"
        else if (c == "\t") out = out "\\t"
        else if (c == "\r") out = out "\\r"
        else {
            v = ord[c] + 0
            if      (v == 8)            out = out "\\b"
            else if (v == 12)           out = out "\\f"
            else if (v >= 1 && v <= 31) out = out sprintf("\\u%04x", v)
            else                        out = out c
        }
    }
    return out
}

# Emit every source IP as a record, in no guaranteed order (pipe through sort if you
# want ordering). Both the csv/tsv table and the json document are built here, so the
# two never drift. flagged is true when the IP is over the threshold.
# Aggregate flagged IPs by AbuseIPDB country (enrich only); unknown/failed -> "??".
function build_countries(    ip, cc) {
    nc_total = 0
    for (ip in counts) {
        if (!is_flagged(ip)) continue
        if ((ip in rep_has) && rep_score[ip] != "?" && rep_country[ip] != "") cc = rep_country[ip]
        else cc = "??"
        if (!(cc in cc_ips)) cc_list[++nc_total] = cc
        cc_ips[cc]++
        cc_att[cc] += counts[ip]
    }
}
# Selection sort the country list by attempts desc, ties by code ascending.
function rank_countries(    i, j, best, t) {
    for (i = 1; i < nc_total; i++) {
        best = i
        for (j = i + 1; j <= nc_total; j++)
            if (cc_att[cc_list[j]] > cc_att[cc_list[best]] ||
                (cc_att[cc_list[j]] == cc_att[cc_list[best]] && cc_list[j] < cc_list[best])) best = j
        if (best != i) { t = cc_list[i]; cc_list[i] = cc_list[best]; cc_list[best] = t }
    }
}

function emit_structured(    ip, sep, flg, first, i) {
    if (fmt == "json") {
        printf "{\n"
        printf "  \"logfile\": \"%s\",\n", json_escape(ENVIRON["PV_LOGFILE"])
        printf "  \"threshold\": %d,\n", threshold
        printf "  \"summary\": {\"total_attempts\": %d, \"unique_source_ips\": %d, \"over_threshold\": %d},\n", total, uniq_count(), over_count()
        printf "  \"attack_types\": {\"failed\": %d, \"invalid\": %d, \"preauth\": %d},\n", type_failed, type_invalid, type_preauth
        if (enrich) {
            build_countries()
            rank_countries()
            printf "  \"countries\": ["
            for (i = 1; i <= nc_total; i++)
                printf "%s{\"code\": \"%s\", \"ips\": %d, \"attempts\": %d}", (i == 1 ? "" : ", "), json_escape(cc_list[i]), cc_ips[cc_list[i]], cc_att[cc_list[i]]
            printf "],\n"
        }
        printf "  \"sources\": ["
        first = 1
        for (ip in counts) {
            printf "%s\n    {\"ip\": \"%s\", \"attempts\": %d, \"failed\": %d, \"invalid\": %d, \"preauth\": %d, \"flagged\": %s%s}", \
                   (first ? "" : ","), json_escape(ip), counts[ip], ipf[ip] + 0, ipi[ip] + 0, ipp[ip] + 0, \
                   (is_flagged(ip) ? "true" : "false"), rep_json(ip)
            first = 0
        }
        printf "%s]\n}\n", (first ? "" : "\n  ")
        return
    }
    # csv or tsv: one record per line, a header first. --enrich adds three columns.
    sep = (fmt == "tsv") ? "\t" : ","
    printf "ip%sattempts%sfailed%sinvalid%spreauth%sflagged%s\n", sep, sep, sep, sep, sep, \
           (enrich ? sep "abuse_score" sep "abuse_reports" sep "abuse_country" : "")
    for (ip in counts) {
        flg = is_flagged(ip) ? "true" : "false"
        printf "%s%s%d%s%d%s%d%s%d%s%s%s\n", ip, sep, counts[ip], sep, ipf[ip] + 0, sep, ipi[ip] + 0, sep, ipp[ip] + 0, sep, flg, rep_cells(ip, sep)
    }
}

END {
    if (structured) {
        # --- Machine-readable export (one-time mode only) ---
        emit_structured()
    } else if (stats) {
        # --- Statistics report (one-time mode only) ---
        n = rank_flagged()
        print "[*] Suspected attackers (over threshold):"
        if (n == 0) print "    (none)"
        else for (i = 1; i <= n; i++)
            printf "[!] %s  (%d attempts)%s\n", fip[i], counts[fip[i]], rep_suffix(fip[i])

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

        # Country breakdown, only when --enrich gave us a country per flagged IP.
        if (enrich) {
            build_countries()
            rank_countries()
            print ""
            print "[*] Flagged by country:"
            if (nc_total == 0) {
                print "    (none)"
            } else {
                for (i = 1; i <= nc_total; i++)
                    printf "    %s: %d attempts from %d IP%s\n", cc_list[i], cc_att[cc_list[i]], cc_ips[cc_list[i]], (cc_ips[cc_list[i]] == 1 ? "" : "s")
            }
        }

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
            printf "[!] Suspected attacker: %s  (%d attempts)%s\n", fip[i], counts[fip[i]], rep_suffix(fip[i])
    }
}
AWK
)

# A --skip-prefix value must be a well-formed CIDR. Validate it with the engine's
# own address parser (one source of truth, so the check and the live filter can
# never disagree) before any work, so a typo is reported up front instead of
# silently matching nothing. SKIP_PREFIX_SET, not an empty-string test, gates this:
# "--skip-prefix ''" is a given-but-empty value (an error), not an absent flag, so
# it must not silently drop a requested filter and exit 0.
if [ "$SKIP_PREFIX_SET" -eq 1 ]; then
    # A backslash in the value would be expanded by awk's -v (e.g. \057 becomes "/"),
    # silently changing the CIDR, so reject it here before it ever reaches awk.
    case "$SKIP_PREFIX" in
        *\\*)
            echo "[ERROR] --skip-prefix must not contain a backslash: $SKIP_PREFIX" >&2
            exit 1
            ;;
    esac
    # The pass reads no input and prints only on error (an [ERROR] on stderr, exit 1).
    if ! LC_ALL=C awk -v skip_prefix="$SKIP_PREFIX" -v check_prefix=1 "$AWK_ENGINE" </dev/null; then
        exit 1
    fi
fi

# --- Banner ---
# Suppressed for the structured formats, whose stdout must be clean csv/tsv/json.
if [ "$FORMAT" = "text" ]; then
    echo "=================================================="
    echo " PORTVAKTEN $VERSION - SSH Brute-Force Detector"
    echo " Log file: $LOGFILE | Threshold: $THRESHOLD attempts"
    echo "=================================================="
    echo ""
fi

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
    LC_ALL=C awk "${AWK_IOPT[@]}" -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=1 -v stats=0 -v skip_private="$SKIP_PRIVATE" -v skip_prefix="$SKIP_PREFIX" -v fmt=text -v window="$WINDOW" -v syslog_year="$SYSLOG_YEAR" -v now_epoch="$NOW_EPOCH" "$AWK_ENGINE" <&3 &
    AWK_PID=$!

    # If tail exits on its own (e.g. the file becomes unreadable), awk reaches EOF
    # and wait returns; stop cleanly either way.
    wait "$AWK_PID"
    cleanup
else
    # --- AbuseIPDB enrichment (optional, one-time) ---
    # Look up each flagged IP and build a reputation table (ip, score, reports,
    # country) for awk to fold into the report and the export. The network call is
    # isolated in abuse_lookup and overridable via PV_ABUSE_FETCH, so the tests run
    # offline; one IP's lookup failing is marked unknown and never aborts the run.
    REPFILE=""
    FLAGCSV=""
    if [ "$ENRICH" -eq 1 ]; then
        REPFILE=$(mktemp "${TMPDIR:-/tmp}/portvakten-rep.XXXXXX") || {
            echo "[ERROR] Could not create a temporary file for enrichment." >&2
            exit 1
        }
        FLAGCSV=$(mktemp "${TMPDIR:-/tmp}/portvakten-flag.XXXXXX") || {
            echo "[ERROR] Could not create a temporary file for enrichment." >&2
            rm -f "$REPFILE"
            exit 1
        }
        trap 'rm -f "$REPFILE" "$FLAGCSV"' EXIT

        abuse_lookup() {   # $1=ip; prints "ip<TAB>score<TAB>reports<TAB>country", score=? on failure
            local ip="$1" json score reports country
            if [ -n "${PV_ABUSE_FETCH:-}" ]; then
                json=$("$PV_ABUSE_FETCH" "$ip" 2>/dev/null) || { printf '%s\t?\t?\t\n' "$ip"; return; }
            else
                json=$(curl -s --max-time 10 -G "https://api.abuseipdb.com/api/v2/check" \
                    --data-urlencode "ipAddress=$ip" -d maxAgeInDays=90 \
                    -H "Key: $ABUSEIPDB_API_KEY" -H "Accept: application/json" 2>/dev/null) \
                    || { printf '%s\t?\t?\t\n' "$ip"; return; }
            fi
            [ -n "$json" ] || { printf '%s\t?\t?\t\n' "$ip"; return; }
            score=$(printf '%s' "$json"   | jq -r '.data.abuseConfidenceScore // empty' 2>/dev/null)
            reports=$(printf '%s' "$json" | jq -r '.data.totalReports // empty'        2>/dev/null)
            country=$(printf '%s' "$json" | jq -r '.data.countryCode // empty'         2>/dev/null)
            # Validate so only clean integers / a 2-letter code reach awk; anything
            # else is a failed lookup, marked unknown rather than trusted.
            case "$score"   in ''|*[!0-9]*) printf '%s\t?\t?\t\n' "$ip"; return ;; esac
            case "$reports" in ''|*[!0-9]*) printf '%s\t?\t?\t\n' "$ip"; return ;; esac
            case "$country" in [A-Za-z][A-Za-z]) ;; *) country='' ;; esac
            printf '%s\t%s\t%s\t%s\n' "$ip" "$score" "$reports" "$country"
        }

        # Discovery pass: run the analysis once to a csv temp file to find the flagged
        # IPs. This awk is GUARDED: if it fails we exit 1 with [ERROR] rather than
        # silently running the enrichment over an empty set and exiting 0 with the
        # reputation fields all null (which would read as "looked up, no data"). The
        # render pass below is guarded the same way.
        if ! PV_LOGFILE="$LOGFILE" LC_ALL=C awk -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=0 -v stats=0 -v skip_private="$SKIP_PRIVATE" -v skip_prefix="$SKIP_PREFIX" -v fmt=csv -v window="$WINDOW" -v syslog_year="$SYSLOG_YEAR" -v now_epoch="$NOW_EPOCH" "$AWK_ENGINE" "$LOGFILE" > "$FLAGCSV"; then
            echo "[ERROR] Analysis failed while selecting flagged IPs for enrichment." >&2
            exit 1
        fi
        # Look up each flagged IP (csv flagged column == true) from that verified output.
        while IFS= read -r ip; do
            [ -n "$ip" ] && abuse_lookup "$ip" >> "$REPFILE"
        done < <(awk -F, 'NR>1 && $NF=="true" { print $1 }' "$FLAGCSV")
    fi

    # One-time mode (default): scan the whole file and report IPs over the
    # threshold. LC_ALL=C keeps parsing byte-oriented (see the follow branch).
    # PV_LOGFILE reaches awk via the environment (ENVIRON) so an odd character in the
    # path is not mangled by awk's -v backslash processing when it goes into the json.
    # Guard the analysis so a failed awk (e.g. a fatal read error) exits 1 with an
    # [ERROR], never a silent exit 0 with empty or partial output. This matters most for
    # the structured exports, whose advertised use is redirecting stdout into a file or
    # a SIEM, where an empty file with success would look like a clean "0 attackers".
    if ! PV_LOGFILE="$LOGFILE" LC_ALL=C awk -v threshold="$THRESHOLD" -v preauth="$INCLUDE_PREAUTH" -v follow=0 -v stats="$STATS" -v skip_private="$SKIP_PRIVATE" -v skip_prefix="$SKIP_PREFIX" -v fmt="$FORMAT" -v enrich="$ENRICH" -v repfile="$REPFILE" -v window="$WINDOW" -v syslog_year="$SYSLOG_YEAR" -v now_epoch="$NOW_EPOCH" "$AWK_ENGINE" "$LOGFILE"; then
        echo "[ERROR] Analysis failed while processing $LOGFILE." >&2
        exit 1
    fi
    # The closing line is part of the human report only; a structured export's stdout
    # stays clean for redirection into a file or a pipe.
    if [ "$FORMAT" = "text" ]; then
        echo ""
        echo "[*] Analysis complete."
    fi
fi
