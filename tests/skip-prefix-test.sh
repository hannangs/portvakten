#!/bin/bash
#
# Tests for --skip-prefix: dropping source IPs inside an operator-specified IPv4 or
# IPv6 CIDR. The headline case is a home IPv6 /64 whose globally routable addresses
# --skip-private cannot recognise as local. Covers exact prefix-length boundaries
# (down to the single bit at the edge of the mask), family mismatch, compressed vs
# exploded IPv6 spelling, interaction with --skip-private, and rejection of malformed
# CIDRs. Uses the modern sshd-session prefix, RFC 3849 documentation IPv6
# (2001:db8::/32) and RFC 5737 documentation IPv4 (203.0.113.0/24).
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-skip-prefix.XXXXXX")"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() { rm -f -- "${TMP_DIR:?}"/*; rmdir -- "$TMP_DIR" 2>/dev/null || true; }
trap cleanup EXIT

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
OUT="$TMP_DIR/out"
FAILURES=()
pass() { echo "[PASS] $1"; }
fail() { FAILURES+=("$1"); echo "[FAIL] $1"; }

emit() {
    local out="$1" count="$2" template="$3" i line
    for (( i=1; i<=count; i++ )); do
        line="${template//%%N%%/$i}"
        printf '%s\n' "$line" >> "$out"
    done
}
assert_has()   { if grep -qF "$2" "$OUT"; then pass "$3"; else fail "$3"; fi; }
assert_lacks() { if grep -qF "$2" "$OUT"; then fail "$3"; else pass "$3"; fi; }

# A shared log: an IPv4 attacker, a "self" device inside a home IPv6 /64, and a real
# IPv6 attacker on a different /64. Each over the threshold so all three would flag
# without any filter.
BASE="$TMP_DIR/base.log"
: > "$BASE"
emit "$BASE" 6 '2026-12-30T10:00:%%N%% h sshd-session[10%%N%%]: Invalid user admin from 203.0.113.42 port 50%%N%%'
emit "$BASE" 8 '2026-12-30T10:01:%%N%% h sshd-session[20%%N%%]: Invalid user admin from 2001:db8:abcd:1234:b1d2:8be3:df31:4fba port 52%%N%%'
emit "$BASE" 7 '2026-12-30T10:02:%%N%% h sshd-session[30%%N%%]: Invalid user admin from 2001:db8:9999::5 port 53%%N%%'

# --- 1. Teeth: with no filter, all three are flagged (proves the filter does work) ---
./portvakten.sh -f "$BASE" -t 5 > "$OUT" 2>&1
assert_has 'v4 present'        '203.0.113.42'                              'baseline: IPv4 attacker flagged without filter'
assert_has 'self present'      '2001:db8:abcd:1234:b1d2:8be3:df31:4fba'   'baseline: in-prefix self device flagged without filter'
assert_has 'other v6 present'  '2001:db8:9999::5'                         'baseline: out-of-prefix IPv6 attacker flagged without filter'

# --- 2. The headline case: a home IPv6 /64 drops only the self device ---
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 2001:db8:abcd:1234::/64 > "$OUT" 2>&1
assert_lacks 'self dropped'    '2001:db8:abcd:1234:b1d2:8be3:df31:4fba'   'skip-prefix v6/64: in-prefix self device dropped'
assert_has   'other v6 kept'   '2001:db8:9999::5'                         'skip-prefix v6/64: out-of-prefix IPv6 attacker kept'
assert_has   'v4 kept'         '203.0.113.42'                             'skip-prefix v6/64: IPv4 attacker kept (different family)'

# --- 3. Exact /64 boundary: the 64th bit decides in vs out ---
# group 4 is 1234 inside the /64; 1235 differs only in the final bit of that group,
# so it is a different /64 and must be kept.
L="$TMP_DIR/edge.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:03:%%N%% h sshd-session[41%%N%%]: Invalid user a from 2001:db8:abcd:1234::9 port 54%%N%%'
emit "$L" 6 '2026-12-30T10:04:%%N%% h sshd-session[42%%N%%]: Invalid user b from 2001:db8:abcd:1235::9 port 55%%N%%'
./portvakten.sh -f "$L" -t 5 --skip-prefix 2001:db8:abcd:1234::/64 > "$OUT" 2>&1
assert_lacks 'edge in dropped'  '2001:db8:abcd:1234::9' 'skip-prefix /64 boundary: address on the network bit dropped'
assert_has   'edge out kept'    '2001:db8:abcd:1235::9' 'skip-prefix /64 boundary: neighbour one bit over kept'
# Widen to /63 and both share the now-masked bit, so both drop.
./portvakten.sh -f "$L" -t 5 --skip-prefix 2001:db8:abcd:1234::/63 > "$OUT" 2>&1
assert_lacks 'both in /63 (a)'  '2001:db8:abcd:1234::9' 'skip-prefix /63: lower neighbour dropped'
assert_lacks 'both in /63 (b)'  '2001:db8:abcd:1235::9' 'skip-prefix /63: upper neighbour dropped'

# --- 4. IPv4 exact prefix-length boundaries ---
L="$TMP_DIR/v4edge.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:05:%%N%% h sshd-session[51%%N%%]: Invalid user a from 203.0.113.42 port 56%%N%%'
# /26: 203.0.113.0/26 covers .0-.63 (drops .42); .64/26 covers .64-.127 (keeps .42).
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.0/26  > "$OUT" 2>&1
assert_lacks 'v4 /26 in'   '203.0.113.42' 'skip-prefix v4 /26: .42 inside 203.0.113.0/26 dropped'
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.64/26 > "$OUT" 2>&1
assert_has   'v4 /26 out'  '203.0.113.42' 'skip-prefix v4 /26: .42 outside 203.0.113.64/26 kept'
# /27: .0/27 covers .0-.31 (keeps .42); .32/27 covers .32-.63 (drops .42).
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.0/27  > "$OUT" 2>&1
assert_has   'v4 /27 out'  '203.0.113.42' 'skip-prefix v4 /27: .42 outside 203.0.113.0/27 kept'
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.32/27 > "$OUT" 2>&1
assert_lacks 'v4 /27 in'   '203.0.113.42' 'skip-prefix v4 /27: .42 inside 203.0.113.32/27 dropped'
# /32 exact host.
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.42/32 > "$OUT" 2>&1
assert_lacks 'v4 /32 in'   '203.0.113.42' 'skip-prefix v4 /32: exact host dropped'
./portvakten.sh -f "$L" -t 5 --skip-prefix 203.0.113.43/32 > "$OUT" 2>&1
assert_has   'v4 /32 out'  '203.0.113.42' 'skip-prefix v4 /32: neighbouring host kept'

# --- 5. Family mismatch: a prefix never touches the other family ---
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 203.0.113.0/24 > "$OUT" 2>&1
assert_lacks 'v4 prefix drops v4'  '203.0.113.42'                           'family: IPv4 prefix drops the IPv4 source'
assert_has   'v4 prefix keeps v6a' '2001:db8:abcd:1234:b1d2:8be3:df31:4fba' 'family: IPv4 prefix leaves IPv6 self untouched'
assert_has   'v4 prefix keeps v6b' '2001:db8:9999::5'                       'family: IPv4 prefix leaves IPv6 attacker untouched'

# --- 6. Compressed vs exploded IPv6 spelling of the SAME prefix behave identically ---
# Exploded network spelling.
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 2001:0db8:abcd:1234:0000:0000:0000:0000/64 > "$OUT" 2>&1
assert_lacks 'exploded net drops' '2001:db8:abcd:1234:b1d2:8be3:df31:4fba' 'spelling: exploded network form drops the same self device'
# A candidate written in exploded form in the log is still matched.
L="$TMP_DIR/explcand.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:06:%%N%% h sshd-session[61%%N%%]: Invalid user a from 2001:0db8:abcd:1234:0000:0000:0000:0007 port 57%%N%%'
./portvakten.sh -f "$L" -t 5 --skip-prefix 2001:db8:abcd:1234::/64 > "$OUT" 2>&1
assert_lacks 'exploded cand drops' '2001:0db8:abcd:1234:0000:0000:0000:0007' 'spelling: exploded candidate address is matched and dropped'

# --- 7. /0 drops the whole family; the other family is untouched ---
./portvakten.sh -f "$BASE" -t 5 --skip-prefix ::/0 > "$OUT" 2>&1
assert_lacks 'v6 /0 drops v6a' '2001:db8:abcd:1234:b1d2:8be3:df31:4fba' 'prefix ::/0: drops all IPv6 (self)'
assert_lacks 'v6 /0 drops v6b' '2001:db8:9999::5'                       'prefix ::/0: drops all IPv6 (attacker)'
assert_has   'v6 /0 keeps v4'  '203.0.113.42'                           'prefix ::/0: leaves IPv4 untouched'

# --- 8. Works together with --skip-private and in --stats mode ---
L="$TMP_DIR/combo.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:07:%%N%% h sshd-session[71%%N%%]: Invalid user a from 192.168.1.153 port 58%%N%%'
emit "$L" 8 '2026-12-30T10:08:%%N%% h sshd-session[72%%N%%]: Invalid user b from 2001:db8:abcd:1234::42 port 59%%N%%'
emit "$L" 7 '2026-12-30T10:09:%%N%% h sshd-session[73%%N%%]: Invalid user c from 2001:db8:9999::5 port 60%%N%%'
./portvakten.sh -f "$L" -t 5 --skip-private --skip-prefix 2001:db8:abcd:1234::/64 --stats > "$OUT" 2>&1
assert_lacks 'combo v4 priv'  '192.168.1.153'           'combo: --skip-private still drops the LAN IPv4 source'
assert_lacks 'combo v6 self'  '2001:db8:abcd:1234::42'  'combo: --skip-prefix drops the home-prefix source'
assert_has   'combo v6 keep'  '2001:db8:9999::5'        'combo: the real attacker survives both filters'
# Only the surviving attacker should be counted in the stats total (7 attempts).
assert_has 'combo total'      'Total attempts:      7'  'combo: stats total counts only the surviving source'

# --- 9. Malformed CIDRs are rejected up front (exit 1); valid ones are accepted ---
assert_reject() { # label value
    # A rejection must exit 1 (AGENTS.md: 1 on any error) AND print [ERROR] to
    # stderr. stdout and stderr go to separate files so a regression to another exit
    # code, or an error sent to stdout / without the [ERROR] tag, is caught.
    local rc=0
    ./portvakten.sh -f "$BASE" -t 5 --skip-prefix "$2" >"$TMP_DIR/so" 2>"$TMP_DIR/se" || rc=$?
    if [ "$rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se"; then
        pass "$1"
    else
        fail "$1"
    fi
}
assert_accept() { # label value
    if ./portvakten.sh -f "$BASE" -t 5 --skip-prefix "$2" >/dev/null 2>&1; then
        pass "$1"
    else
        fail "$1"
    fi
}
assert_reject 'reject: no slash'         '203.0.113.0'
assert_reject 'reject: bare word'        'garbage'
assert_reject 'reject: v4 prefix >32'    '203.0.113.0/33'
assert_reject 'reject: v6 prefix >128'   '2001:db8::/129'
assert_reject 'reject: octet >255'       '999.0.0.0/8'
assert_reject 'reject: triple colon'     '2001:db8:::1/64'
assert_reject 'reject: negative prefix'  '203.0.113.0/-1'
assert_reject 'reject: empty prefix'     '203.0.113.0/'
assert_reject 'reject: non-numeric len'  '203.0.113.0/ab'
assert_reject 'reject: empty value'      ''
assert_reject 'reject: backslash'        '203.0.113.0\05724'
assert_accept 'accept: v4 /24'           '203.0.113.0/24'
assert_accept 'accept: v4 /0'            '0.0.0.0/0'
assert_accept 'accept: v6 /64'           '2001:db8:abcd:1234::/64'
assert_accept 'accept: v6 /128 host'     '2001:db8::1/128'
assert_accept 'accept: v6 ::/0'          '::/0'

# --- 10. --skip-prefix needs a value (exit 1 + [ERROR] on stderr) ---
mv_rc=0
./portvakten.sh -f "$BASE" -t 5 --skip-prefix >"$TMP_DIR/so" 2>"$TMP_DIR/se" || mv_rc=$?
if [ "$mv_rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se"; then
    pass 'missing value: --skip-prefix with no argument exits 1 with [ERROR]'
else
    fail 'missing value: --skip-prefix with no argument exits 1 with [ERROR]'
fi

# --- 11. Extra matching coverage: /128 host and 0.0.0.0/0 (locks in the edges) ---
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 2001:db8:9999::5/128 > "$OUT" 2>&1
assert_lacks 'v6 /128 in'  '2001:db8:9999::5'                       'skip-prefix v6 /128: exact host dropped'
assert_has   'v6 /128 oth' '2001:db8:abcd:1234:b1d2:8be3:df31:4fba' 'skip-prefix v6 /128: other IPv6 kept'
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 2001:db8:9999::6/128 > "$OUT" 2>&1
assert_has   'v6 /128 out' '2001:db8:9999::5'                       'skip-prefix v6 /128: neighbouring host kept'
./portvakten.sh -f "$BASE" -t 5 --skip-prefix 0.0.0.0/0 > "$OUT" 2>&1
assert_lacks 'v4 /0 drops' '203.0.113.42'                           'skip-prefix 0.0.0.0/0: drops all IPv4'
assert_has   'v4 /0 keeps' '2001:db8:9999::5'                       'skip-prefix 0.0.0.0/0: leaves IPv6 untouched'

# --- Summary ---
echo ""
if [ ${#FAILURES[@]} -eq 0 ]; then
    echo "All skip-prefix tests passed."
    exit 0
else
    echo "${#FAILURES[@]} skip-prefix test(s) failed:"
    printf '  - %s\n' "${FAILURES[@]}"
    exit 1
fi
