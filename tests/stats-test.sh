#!/bin/bash
#
# Tests for the --stats report and the --skip-private filter. Uses the modern
# sshd-session log prefix and RFC 5737 documentation IPs only. One private
# (RFC1918) address stands in for "our own" LAN/admin traffic.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-stats.XXXXXX")"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() { rm -f -- "${TMP_DIR:?}"/*; rmdir -- "$TMP_DIR" 2>/dev/null || true; }
trap cleanup EXIT

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
OUT="$TMP_DIR/out"
FAILURES=()
pass() { echo "[PASS] $1"; }
fail() { FAILURES+=("$1"); echo "[FAIL] $1"; }

# Append $2 lines of template $3 to file $1 (%%N%% = line number).
emit() {
    local out="$1" count="$2" template="$3" i line
    for (( i=1; i<=count; i++ )); do
        line="${template//%%N%%/$i}"
        printf '%s\n' "$line" >> "$out"
    done
}

assert_has() {
    if grep -qE "$2" "$OUT"; then pass "$3"; else fail "$3"; fi
}
assert_lacks() {
    if grep -qE "$2" "$OUT"; then fail "$3"; else pass "$3"; fi
}

# --- Build one log: two public attackers and one private (our) host ---
LOG="$TMP_DIR/auth.log"
: > "$LOG"
emit "$LOG" 8 '2026-12-30T10:00:%%N%% h sshd-session[10%%N%%]: Invalid user ubuntu from 203.0.113.100 port 50%%N%%'
emit "$LOG" 6 '2026-12-30T10:01:%%N%% h sshd-session[20%%N%%]: Failed password for root from 203.0.113.101 port 51%%N%% ssh2'
emit "$LOG" 7 '2026-12-30T10:02:%%N%% h sshd-session[30%%N%%]: Invalid user admin from 192.168.1.50 port 52%%N%%'
echo '2026-12-30T10:03:01 h sshd-session[4001]: Accepted password for beekeeper from 203.0.113.9 port 6000 ssh2' >> "$LOG"

# --- 1. --stats report contents (no filter) ---
./portvakten.sh -f "$LOG" -t 5 --stats > "$OUT" 2>&1
assert_has   'total attempts count'        'Total attempts: +21'       'stats: total attempts is 21'
assert_has   'unique IP count'             'Unique source IPs: +3'     'stats: unique source IPs is 3'
assert_has   'over threshold count'        'Over threshold: +3'        'stats: over-threshold is 3'
assert_has   'failed password type'        'Failed password: +6'       'stats: failed-password type is 6'
assert_has   'invalid user type'           'Invalid user: +15'         'stats: invalid-user type is 15'
assert_has   'top username ubuntu'         '8  ubuntu'                 'stats: top username ubuntu (8)'
assert_has   'top username admin'          '7  admin'                  'stats: username admin (7)'
assert_has   'top username root'           '6  root'                   'stats: username root (6)'
assert_lacks 'accepted login excluded'     'beekeeper'                 'stats: successful login never counted as a username'
assert_has   'flagged attacker listed'     'Suspected attacker.* 203.0.113.100|203.0.113.100  \(8' 'stats: flags 203.0.113.100'

# --- 2. --skip-private drops the private host from detection and stats ---
./portvakten.sh -f "$LOG" -t 5 --stats --skip-private > "$OUT" 2>&1
assert_lacks 'private IP removed'          '192\.168\.1\.50'           'skip-private: 192.168.1.50 is gone'
assert_lacks 'private-only user removed'   ' admin'                    'skip-private: admin (only from the private host) is gone'
assert_has   'public attacker kept'        '203\.0\.113\.100'          'skip-private: public attacker 203.0.113.100 kept'
assert_has   'totals adjusted'             'Total attempts: +14'       'skip-private: total drops to 14'
assert_has   'unique adjusted'             'Unique source IPs: +2'     'skip-private: unique drops to 2'

# --- 3. --skip-private also filters plain (non-stats) detection ---
./portvakten.sh -f "$LOG" -t 5 --skip-private > "$OUT" 2>&1
assert_lacks 'private not flagged'         '192\.168\.1\.50'           'skip-private: private IP not flagged in default mode'
assert_has   'public still flagged'        '203\.0\.113\.100'          'skip-private: public IP still flagged in default mode'

# --- 3b. Usernames are counted once per guess, not once per log line ---
# A single invalid-user guess appears as BOTH "Invalid user X" and "Failed password
# for invalid user X", so it must count once, not twice. A valid-user guess appears
# only as "Failed password for Y" and must also count once.
DEDUP="$TMP_DIR/dedup.log"
: > "$DEDUP"
emit "$DEDUP" 6 '2026-12-30T11:00:%%N%% h sshd-session[70%%N%%]: Invalid user bob from 203.0.113.120 port 70%%N%%'
emit "$DEDUP" 6 '2026-12-30T11:01:%%N%% h sshd-session[70%%N%%]: Failed password for invalid user bob from 203.0.113.120 port 70%%N%% ssh2'
emit "$DEDUP" 6 '2026-12-30T11:02:%%N%% h sshd-session[71%%N%%]: Failed password for root from 203.0.113.121 port 71%%N%% ssh2'
./portvakten.sh -f "$DEDUP" -t 1 --stats > "$OUT" 2>&1
assert_has   'invalid-user guess once'   '(^| )6  bob$'   'dedup: invalid-user guess bob counts once (6), not per line'
assert_lacks 'invalid-user not doubled'  '12  bob'        'dedup: bob is never counted as 12'
assert_has   'valid-user guess counted'  '(^| )6  root$'  'dedup: valid-user Failed password root counts (6)'
assert_lacks 'keyword not a username'    '^ +[0-9]+ +invalid$' 'dedup: the word "invalid" is never shown as a username'

# --- 3c. --skip-private covers every documented range, and only those ---
RANGES="$TMP_DIR/ranges.log"
: > "$RANGES"
emit "$RANGES" 6 '2026-12-30T12:00:%%N%% h sshd-session[81%%N%%]: Invalid user a from 10.1.2.3 port 60%%N%%'
emit "$RANGES" 6 '2026-12-30T12:01:%%N%% h sshd-session[82%%N%%]: Invalid user b from 127.0.0.5 port 61%%N%%'
emit "$RANGES" 6 '2026-12-30T12:02:%%N%% h sshd-session[83%%N%%]: Invalid user c from 169.254.9.9 port 62%%N%%'
emit "$RANGES" 6 '2026-12-30T12:03:%%N%% h sshd-session[84%%N%%]: Invalid user d from 172.20.1.1 port 63%%N%%'
emit "$RANGES" 6 '2026-12-30T12:04:%%N%% h sshd-session[85%%N%%]: Invalid user e from 192.168.5.5 port 64%%N%%'
# exact low-subnet and the 172 block boundaries, which must all be dropped
emit "$RANGES" 6 '2026-12-30T12:08:%%N%% h sshd-session[89%%N%%]: Invalid user i from 10.0.0.9 port 68%%N%%'
emit "$RANGES" 6 '2026-12-30T12:09:%%N%% h sshd-session[840%%N%%]: Invalid user j from 172.16.0.1 port 69%%N%%'
emit "$RANGES" 6 '2026-12-30T12:14:%%N%% h sshd-session[850%%N%%]: Invalid user k from 172.31.255.254 port 70%%N%%'
# boundary neighbours that are NOT private and must be kept
emit "$RANGES" 6 '2026-12-30T12:05:%%N%% h sshd-session[86%%N%%]: Invalid user f from 172.15.0.1 port 65%%N%%'
emit "$RANGES" 6 '2026-12-30T12:06:%%N%% h sshd-session[87%%N%%]: Invalid user g from 172.32.0.1 port 66%%N%%'
emit "$RANGES" 6 '2026-12-30T12:07:%%N%% h sshd-session[88%%N%%]: Invalid user h from 192.169.0.1 port 67%%N%%'
emit "$RANGES" 6 '2026-12-30T12:15:%%N%% h sshd-session[860%%N%%]: Invalid user m from 11.0.0.1 port 71%%N%%'
./portvakten.sh -f "$RANGES" -t 5 --skip-private > "$OUT" 2>&1
assert_lacks 'drop 10/8'      '10\.1\.2\.3'       'skip-private: 10.0.0.0/8 dropped'
assert_lacks 'drop 10.0 sub'  '10\.0\.0\.9'       'skip-private: 10.0.x dropped (not just 10.1+)'
assert_lacks 'drop 127/8'     '127\.0\.0\.5'      'skip-private: 127.0.0.0/8 dropped'
assert_lacks 'drop 169.254'   '169\.254\.9\.9'    'skip-private: 169.254.0.0/16 dropped'
assert_lacks 'drop 172.16-31' '172\.20\.1\.1'     'skip-private: 172.16.0.0/12 dropped'
assert_lacks 'drop 172.16 lo' '172\.16\.0\.1'     'skip-private: 172.16.x dropped (lower bound)'
assert_lacks 'drop 172.31 hi' '172\.31\.255\.254' 'skip-private: 172.31.x dropped (upper bound)'
assert_lacks 'drop 192.168'   '192\.168\.5\.5'    'skip-private: 192.168.0.0/16 dropped'
assert_has   'keep 11/8'      '11\.0\.0\.1'       'skip-private: 11.x kept (above 10/8)'
assert_has   'keep 172.15'    '172\.15\.0\.1'     'skip-private: 172.15.x kept (below the private block)'
assert_has   'keep 172.32'    '172\.32\.0\.1'     'skip-private: 172.32.x kept (above the private block)'
assert_has   'keep 192.169'   '192\.169\.0\.1'    'skip-private: 192.169.x kept (not 192.168)'

# --- 3d. Attack-type breakdown counts pre-auth probes under -p ---
PRE="$TMP_DIR/preauth.log"
: > "$PRE"
emit "$PRE" 4 '2026-12-30T12:10:%%N%% h sshd-session[90%%N%%]: Received disconnect from 203.0.113.130 port 61%%N%%:11: msg [preauth]'
emit "$PRE" 3 '2026-12-30T12:11:%%N%% h sshd-session[91%%N%%]: Invalid user admin from 203.0.113.131 port 62%%N%%'
./portvakten.sh -f "$PRE" -t 1 -p --stats > "$OUT" 2>&1
assert_has 'preauth type counted' 'Pre-auth probes: +4' 'stats: pre-auth type counts 4 under -p'
assert_has 'invalid type counted' 'Invalid user: +3'    'stats: invalid-user type counts 3'

# --- 3e. Control bytes in an attacker username are neutralised for display ---
CTRL="$TMP_DIR/ctrl.log"
: > "$CTRL"
for i in 1 2 3 4 5 6; do
    printf '2026-12-30T13:00:0%d h sshd-session[920%d]: Invalid user ad\x1bmin from 203.0.113.140 port 700%d\n' "$i" "$i" "$i" >> "$CTRL"
done
./portvakten.sh -f "$CTRL" -t 1 --stats > "$OUT" 2>&1
assert_has 'control byte neutralised' 'ad\?min' 'stats: ESC in username is replaced with ? for display'

# --- 4. --stats cannot combine with --follow ---
status=0
./portvakten.sh -f "$LOG" -t 5 --stats --follow >/dev/null 2>&1 || status=$?
if [ "$status" -eq 1 ]; then pass 'stats+follow is rejected with exit 1'; else fail 'stats+follow is rejected with exit 1'; fi

echo ""
if [ "${#FAILURES[@]}" -eq 0 ]; then
    echo "[PASS] All stats tests passed."
    exit 0
fi
echo "[FAIL] ${#FAILURES[@]} check(s) failed."
exit 1
