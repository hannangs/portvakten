#!/bin/bash
#
# Tests for --window <minutes> (time-windowed thresholds). A burst of more than
# --threshold events inside the window is flagged; the same number of events spread out
# beyond the window is not. Covers the window/cumulative difference, the exact window
# edge, ISO 8601 parsing (offset, Z, fractional seconds), un-parseable timestamps being
# skipped for windowing but still counted, interaction with --stats/--format, and the
# validation. Uses the modern sshd-session prefix and RFC 5737 / RFC 3849 ranges.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-window.XXXXXX")"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() { rm -f -- "${TMP_DIR:?}"/*; rmdir -- "$TMP_DIR" 2>/dev/null || true; }
trap cleanup EXIT

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
OUT="$TMP_DIR/out"
FAILURES=()
pass() { echo "[PASS] $1"; }
fail() { FAILURES+=("$1"); echo "[FAIL] $1"; }
assert_has()   { if grep -qF "$2" "$OUT"; then pass "$3"; else fail "$3"; fi; }
assert_lacks() { if grep -qF "$2" "$OUT"; then fail "$3"; else pass "$3"; fi; }
line() { printf '%s h sshd-session[%s]: Invalid user admin from %s port %s\n' "$1" "$2" "$3" "$4"; }

# --- Core log: a burst IP and a slow IP, each with 6 events (threshold 5 -> flag at 6) ---
# 203.0.113.42: 6 events within 25 seconds -> inside a 5-minute window.
# 203.0.113.99: 6 events 10 minutes apart  -> never 6 inside any 5-minute window.
CORE="$TMP_DIR/core.log"; : > "$CORE"
for s in 00 05 10 15 20 25; do line "2027-01-02T10:00:${s}+01:00" "1$s" 203.0.113.42 "5$s"; done >> "$CORE"
for m in 00 10 20 30 40 50; do line "2027-01-02T10:${m}:00+01:00" "2$m" 203.0.113.99 "6$m"; done >> "$CORE"

# --- 1. Cumulative (no --window): both flagged (6 > 5 each) ---
./portvakten.sh -f "$CORE" -t 5 > "$OUT" 2>&1
assert_has 'cum burst' '203.0.113.42' 'cumulative: burst IP flagged'
assert_has 'cum slow'  '203.0.113.99' 'cumulative: slow IP also flagged (unchanged default behaviour)'

# --- 2. --window 5: only the burst is flagged; the slow trickle is not ---
./portvakten.sh -f "$CORE" -t 5 --window 5 > "$OUT" 2>&1
assert_has   'win burst' '203.0.113.42' 'window: burst (6 in <1 min) flagged'
assert_lacks 'win slow'  '203.0.113.99' 'window: slow trickle (6 over 50 min) not flagged'

# --- 3. Exact window edge (threshold 3 -> flag at 4 events; window 1 minute = 60s) ---
EDGE="$TMP_DIR/edge.log"
{
    # 203.0.113.10: 4 events spanning exactly 60s -> flagged (span <= window).
    line "2027-01-02T10:00:00+01:00" 1001 203.0.113.10 101
    line "2027-01-02T10:00:20+01:00" 1002 203.0.113.10 102
    line "2027-01-02T10:00:40+01:00" 1003 203.0.113.10 103
    line "2027-01-02T10:01:00+01:00" 1004 203.0.113.10 104
    # 203.0.113.11: 4 events spanning 61s -> not flagged (no 4 within 60s).
    line "2027-01-02T10:00:00+01:00" 2001 203.0.113.11 201
    line "2027-01-02T10:00:20+01:00" 2002 203.0.113.11 202
    line "2027-01-02T10:00:40+01:00" 2003 203.0.113.11 203
    line "2027-01-02T10:01:01+01:00" 2004 203.0.113.11 204
} > "$EDGE"
./portvakten.sh -f "$EDGE" -t 3 --window 1 > "$OUT" 2>&1
assert_has   'edge in'  '203.0.113.10' 'window edge: 4 events spanning exactly 60s flagged'
assert_lacks 'edge out' '203.0.113.11' 'window edge: 4 events spanning 61s not flagged'

# --- 4. ISO 8601 variants parse: a Z / fractional-second burst still flags ---
ZLOG="$TMP_DIR/z.log"; : > "$ZLOG"
for s in 00 05 10 15 20 25; do line "2027-01-02T09:00:${s}.123456Z" "30$s" 198.51.100.5 "7$s"; done >> "$ZLOG"
./portvakten.sh -f "$ZLOG" -t 5 --window 5 > "$OUT" 2>&1
assert_has 'iso z frac' '198.51.100.5' 'window: Z and fractional-second timestamps parse and flag'

# --- 5. Un-parseable timestamp: skipped for windowing, still counted cumulatively ---
BAD="$TMP_DIR/bad.log"; : > "$BAD"
for i in 1 2 3 4 5 6; do line "notadate" "400$i" 198.51.100.6 "8$i"; done >> "$BAD"
./portvakten.sh -f "$BAD" -t 5 --window 5 > "$OUT" 2>&1
assert_lacks 'bad win'  '198.51.100.6' 'window: un-parseable-timestamp IP not window-flagged'
./portvakten.sh -f "$BAD" -t 5 > "$OUT" 2>&1
assert_has 'bad cum' '198.51.100.6' 'cumulative: un-parseable-timestamp IP still counted and flagged'

# --- 6. Interaction with --format and --stats uses the windowed flagged set ---
./portvakten.sh -f "$CORE" -t 5 --window 5 --format csv > "$OUT" 2>&1
assert_has 'csv burst true'  '203.0.113.42,6,0,6,0,true'  'window+csv: burst row flagged=true'
assert_has 'csv slow false'  '203.0.113.99,6,0,6,0,false' 'window+csv: slow row flagged=false'
./portvakten.sh -f "$CORE" -t 5 --window 5 --stats > "$OUT" 2>&1
assert_has   'stats burst'   '[!] 203.0.113.42'          'window+stats: burst in the flagged list'
assert_lacks 'stats slow'    '[!] 203.0.113.99'          'window+stats: slow not in the flagged list'
assert_has   'stats total'   'Total attempts:      12'   'window+stats: slow still counted in the total'

# --- 7. Validation ---
assert_reject() { # label args...
    local label="$1"; shift
    local rc=0
    ./portvakten.sh -f "$CORE" "$@" >"$TMP_DIR/so" 2>"$TMP_DIR/se" || rc=$?
    if [ "$rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se" && [ ! -s "$TMP_DIR/so" ]; then pass "$label"; else fail "$label"; fi
}
assert_reject 'reject: --window abc'       -t 5 --window abc
assert_reject 'reject: --window 0'         -t 5 --window 0
assert_reject 'reject: --window no value'  -t 5 --window

# --- Summary ---
echo ""
if [ ${#FAILURES[@]} -eq 0 ]; then
    echo "All window tests passed."
    exit 0
else
    echo "${#FAILURES[@]} window test(s) failed:"
    printf '  - %s\n' "${FAILURES[@]}"
    exit 1
fi
