#!/bin/bash
#
# Tests for IPv6 detection, the first/last log-injection guard on IPv6 sources, the
# IPv6 side of --skip-private, and rejection of malformed IPv6. Uses the modern
# sshd-session prefix, RFC 3849 documentation IPv6 (2001:db8::/32) and RFC 5737
# documentation IPv4.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-ipv6.XXXXXX")"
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

# --- 1. A global IPv6 attacker is detected ---
L="$TMP_DIR/global.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:00:%%N%% h sshd-session[11%%N%%]: Invalid user admin from 2001:db8:aa::7 port 50%%N%%'
./portvakten.sh -f "$L" -t 5 > "$OUT" 2>&1
assert_has 'v6 flagged' '2001:db8:aa::7' 'ipv6: a global IPv6 attacker is flagged'

# --- 2. Injection guard on IPv6, same as IPv4 ---
# Username line: a planted fake FIRST must lose to the real LAST source.
L="$TMP_DIR/inj-user.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:01:%%N%% h sshd-session[1]: Invalid user x from 2001:db8:bad::99 port 22 from 2001:db8:aa::7 port 50%%N%%'
./portvakten.sh -f "$L" -t 5 > "$OUT" 2>&1
assert_has   'v6 real last wins'   '2001:db8:aa::7'  'ipv6 injection: username line resolves to the real last source'
assert_lacks 'v6 planted loses'    '2001:db8:bad::99' 'ipv6 injection: planted first address is not flagged'

# Disconnect line: the real FIRST source must win over a planted one in the reason.
L="$TMP_DIR/inj-disc.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:02:%%N%% h sshd-session[1]: Received disconnect from 2001:db8:aa::5 port 22:11: r from 2001:db8:bad::1 port 50%%N%% [preauth]'
./portvakten.sh -f "$L" -t 5 -p > "$OUT" 2>&1
assert_has   'v6 real first wins'  '2001:db8:aa::5'  'ipv6 injection: disconnect line resolves to the real first source'
assert_lacks 'v6 planted loses 2'  '2001:db8:bad::1' 'ipv6 injection: planted reason address is not flagged'

# --- 3. --skip-private covers IPv6 loopback, link-local and unique-local ---
L="$TMP_DIR/priv6.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:03:%%N%% h sshd-session[21%%N%%]: Invalid user a from ::1 port 60%%N%%'
emit "$L" 6 '2026-12-30T10:04:%%N%% h sshd-session[22%%N%%]: Invalid user b from fe80::dead port 61%%N%%'
emit "$L" 6 '2026-12-30T10:05:%%N%% h sshd-session[23%%N%%]: Invalid user c from fd12:3456::1 port 62%%N%%'
emit "$L" 6 '2026-12-30T10:06:%%N%% h sshd-session[24%%N%%]: Invalid user d from 2001:db8:99::2 port 63%%N%%'
./portvakten.sh -f "$L" -t 5 --skip-private > "$OUT" 2>&1
assert_lacks 'drop ::1'       '::1'              'skip-private v6: loopback ::1 dropped'
assert_lacks 'drop fe80'      'fe80::dead'       'skip-private v6: link-local fe80::/10 dropped'
assert_lacks 'drop fd ULA'    'fd12:3456::1'     'skip-private v6: unique-local fc00::/7 dropped'
assert_has   'keep v6 global' '2001:db8:99::2'   'skip-private v6: global 2001:db8:: kept'

# --- 4. Malformed IPv6 is never counted ---
L="$TMP_DIR/bad6.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:07:%%N%% h sshd-session[31%%N%%]: Invalid user x from 1::2::3 port 70%%N%%'
emit "$L" 6 '2026-12-30T10:08:%%N%% h sshd-session[32%%N%%]: Invalid user y from 1:2:3:4:5:6:7:8:9 port 71%%N%%'
emit "$L" 6 '2026-12-30T10:09:%%N%% h sshd-session[33%%N%%]: Invalid user z from 12345::1 port 72%%N%%'
emit "$L" 6 '2026-12-30T10:10:%%N%% h sshd-session[34%%N%%]: Invalid user w from gggg::1 port 73%%N%%'
emit "$L" 2 '2026-12-30T10:11:%%N%% h sshd-session[35%%N%%]: Invalid user ok from 2001:db8:7::7 port 74%%N%%'
./portvakten.sh -f "$L" -t 1 > "$OUT" 2>&1
assert_lacks 'reject triple colon' '1::2::3'           'ipv6 reject: "1::2::3" is not an address'
assert_lacks 'reject 9 groups'     '1:2:3:4:5:6:7:8:9' 'ipv6 reject: nine groups is not an address'
assert_lacks 'reject 5-digit grp'  '12345'             'ipv6 reject: a 5-hex-digit group is invalid'
assert_lacks 'reject non-hex'      'gggg'              'ipv6 reject: non-hex groups are invalid'
assert_has   'valid one survives'  '2001:db8:7::7'     'ipv6 reject: a valid address in the same file still counts'

# --- 5. Mixed IPv4 and IPv6 in one log, both counted ---
L="$TMP_DIR/mixed.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:12:%%N%% h sshd-session[41%%N%%]: Invalid user admin from 203.0.113.60 port 80%%N%%'
emit "$L" 6 '2026-12-30T10:13:%%N%% h sshd-session[42%%N%%]: Invalid user admin from 2001:db8:5::5 port 81%%N%%'
./portvakten.sh -f "$L" -t 5 --stats > "$OUT" 2>&1
assert_has 'mixed v4 flagged' '203.0.113.60'   'mixed: IPv4 attacker flagged alongside IPv6'
assert_has 'mixed v6 flagged' '2001:db8:5::5'  'mixed: IPv6 attacker flagged alongside IPv4'
assert_has 'mixed unique 2'   'Unique source IPs:   2' 'mixed: both counted as distinct sources in stats'

# --- 6. Stray leading/trailing colons and bad group counts are rejected ---
# These are NOT IPv6 addresses. Only the one valid control should be flagged.
L="$TMP_DIR/stray.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:14:%%N%% h sshd-session[61%%N%%]: Invalid user u from :2001:db8::1 port 90%%N%%'
emit "$L" 6 '2026-12-30T10:15:%%N%% h sshd-session[62%%N%%]: Invalid user u from ::1: port 91%%N%%'
emit "$L" 6 '2026-12-30T10:16:%%N%% h sshd-session[63%%N%%]: Invalid user u from 1:2:3:4:5:6:7: port 92%%N%%'
emit "$L" 6 '2026-12-30T10:17:%%N%% h sshd-session[64%%N%%]: Invalid user u from 1:2:3:4:5:6:7::8 port 93%%N%%'
emit "$L" 6 '2026-12-30T10:18:%%N%% h sshd-session[65%%N%%]: Invalid user u from 1:::2 port 94%%N%%'
emit "$L" 6 '2026-12-30T10:40:%%N%% h sshd-session[67%%N%%]: Invalid user u from 1:2:3:4:5:6:7 port 98%%N%%'
emit "$L" 6 '2026-12-30T10:19:%%N%% h sshd-session[66%%N%%]: Invalid user u from 2001:db8:cafe::1 port 95%%N%%'
./portvakten.sh -f "$L" -t 5 > "$OUT" 2>&1
assert_has 'valid control flagged' '2001:db8:cafe::1' 'ipv6 reject: the one valid address is flagged'
sc=$(grep -c 'Suspected attacker:' "$OUT" || true)
if [ "$sc" -eq 1 ]; then pass 'ipv6 reject: only the valid address flagged (6 malformed rejected, incl. 7-group uncompressed)'
else fail 'ipv6 reject: only the valid address flagged (6 malformed rejected, incl. 7-group uncompressed)'; fi

# --- 7. A "::" compressing a single group at either end is valid ---
L="$TMP_DIR/b2.log"
: > "$L"
emit "$L" 6 '2026-12-30T10:20:%%N%% h sshd-session[71%%N%%]: Invalid user u from 1:2:3:4:5:6:7:: port 96%%N%%'
emit "$L" 6 '2026-12-30T10:21:%%N%% h sshd-session[72%%N%%]: Invalid user u from ::1:2:3:4:5:6:7 port 97%%N%%'
emit "$L" 6 '2026-12-30T10:41:%%N%% h sshd-session[73%%N%%]: Invalid user u from 2001:db8:85a3:8d3:1319:8a2e:370:7334 port 99%%N%%'
./portvakten.sh -f "$L" -t 5 > "$OUT" 2>&1
assert_has 'accept trailing :: one' '1:2:3:4:5:6:7::' 'ipv6 accept: 7 groups + "::" is a valid 8-group address'
assert_has 'accept leading :: one'  '::1:2:3:4:5:6:7' 'ipv6 accept: "::" + 7 groups is a valid 8-group address'
assert_has 'accept full 8 groups'   '2001:db8:85a3:8d3:1319:8a2e:370:7334' 'ipv6 accept: an uncompressed 8-group address is valid'

# --- 8. --skip-private matches the three ranges exactly (boundary neighbours) ---
L="$TMP_DIR/bound6.log"
: > "$L"
# in-range: must be dropped
emit "$L" 6 '2026-12-30T10:22:%%N%% h sshd-session[81%%N%%]: Invalid user u from fe80::1 port A0%%N%%'
emit "$L" 6 '2026-12-30T10:23:%%N%% h sshd-session[82%%N%%]: Invalid user u from febf::1 port A1%%N%%'
emit "$L" 6 '2026-12-30T10:24:%%N%% h sshd-session[83%%N%%]: Invalid user u from fc00::1 port A2%%N%%'
emit "$L" 6 '2026-12-30T10:25:%%N%% h sshd-session[84%%N%%]: Invalid user u from fdff::1 port A3%%N%%'
emit "$L" 6 '2026-12-30T10:26:%%N%% h sshd-session[85%%N%%]: Invalid user u from ::01 port A4%%N%%'
# out-of-range: must be kept
emit "$L" 6 '2026-12-30T10:27:%%N%% h sshd-session[86%%N%%]: Invalid user u from fe7f::1 port A5%%N%%'
emit "$L" 6 '2026-12-30T10:28:%%N%% h sshd-session[87%%N%%]: Invalid user u from fec0::1 port A6%%N%%'
emit "$L" 6 '2026-12-30T10:29:%%N%% h sshd-session[88%%N%%]: Invalid user u from fe8::1 port A7%%N%%'
emit "$L" 6 '2026-12-30T10:30:%%N%% h sshd-session[89%%N%%]: Invalid user u from fbff::1 port A8%%N%%'
emit "$L" 6 '2026-12-30T10:31:%%N%% h sshd-session[811%%N%%]: Invalid user u from ff02::1 port A9%%N%%'
emit "$L" 6 '2026-12-30T10:32:%%N%% h sshd-session[812%%N%%]: Invalid user u from fc::1 port B0%%N%%'
emit "$L" 6 '2026-12-30T10:33:%%N%% h sshd-session[813%%N%%]: Invalid user u from ::2 port B1%%N%%'
emit "$L" 6 '2026-12-30T10:35:%%N%% h sshd-session[815%%N%%]: Invalid user u from ::10 port B3%%N%%'
emit "$L" 6 '2026-12-30T10:34:%%N%% h sshd-session[814%%N%%]: Invalid user u from 2001:db8::9 port B2%%N%%'
./portvakten.sh -f "$L" -t 5 --skip-private > "$OUT" 2>&1
assert_lacks 'drop fe80'   'fe80::1'   'skip-private v6: fe80::1 dropped'
assert_lacks 'drop febf'   'febf::1'   'skip-private v6: febf::1 (top of fe80::/10) dropped'
assert_lacks 'drop fc00'   'fc00::1'   'skip-private v6: fc00::1 dropped'
assert_lacks 'drop fdff'   'fdff::1'   'skip-private v6: fdff::1 (top of fc00::/7) dropped'
assert_lacks 'drop ::01'   '::01'      'skip-private v6: loopback spelling ::01 dropped'
assert_has   'keep fe7f'   'fe7f::1'   'skip-private v6: fe7f::1 (below fe80::/10) kept'
assert_has   'keep fec0'   'fec0::1'   'skip-private v6: fec0::1 (above fe80::/10) kept'
assert_has   'keep fe8'    'fe8::1'    'skip-private v6: fe8::1 (0fe8::, not fe80::/10) kept'
assert_has   'keep fbff'   'fbff::1'   'skip-private v6: fbff::1 (below fc00::/7) kept'
assert_has   'keep ff02'   'ff02::1'   'skip-private v6: ff02::1 (multicast, not ULA) kept'
assert_has   'keep fc short' 'fc::1'   'skip-private v6: fc::1 (00fc::, not fc00::/7) kept'
assert_has   'keep ::2'    '::2'       'skip-private v6: ::2 (not loopback) kept'
assert_has   'keep ::10'   '::10'      'skip-private v6: ::10 (not loopback ::1) kept'
assert_has   'keep global' '2001:db8::9' 'skip-private v6: global address kept'

echo ""
if [ "${#FAILURES[@]}" -eq 0 ]; then
    echo "[PASS] All IPv6 tests passed."
    exit 0
fi
echo "[FAIL] ${#FAILURES[@]} check(s) failed."
exit 1
