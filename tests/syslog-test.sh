#!/bin/bash
#
# Tests for traditional BSD syslog timestamp support in --window detection. sshd logs
# appear with two timestamp styles: ISO 8601 (one field, modern rsyslog; covered by
# window-test.sh) and traditional BSD syslog ("Jan  2 10:00:01", three fields, no year,
# no timezone). These tests confirm the traditional style is auto-detected and windowed
# correctly: the window/cumulative difference, the exact edge, zero- and space-padded
# days, the New Year rollover (no year in the format), un-parseable timestamps skipped
# for windowing but still counted, and --format/--stats on the windowed set. A mutant
# check proves the suite actually depends on the syslog parser. The inferred year and
# "now" are pinned via PV_SYSLOG_YEAR / PV_NOW_EPOCH so results never depend on the day
# the tests run. Uses the modern sshd-session prefix and RFC 5737 / RFC 3849 ranges.
set -euo pipefail
export LC_ALL=C

# Pin year inference: syslog year 2027, "now" = 2027-01-03 00:00:00 UTC. Every "Jan  2"
# entry is then in the past (kept in 2027); "Dec 31" is read as the previous year.
export PV_SYSLOG_YEAR=2027
export PV_NOW_EPOCH=1798934400

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-syslog.XXXXXX")"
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
# A traditional BSD syslog line: "$1" is the whole "Mon D HH:MM:SS" stamp (three fields),
# "$2" PID (numeric, or the prefix regex skips it), "$3" source IP, "$4" source port.
tline() { printf '%s h sshd-session[%s]: Invalid user admin from %s port %s\n' "$1" "$2" "$3" "$4"; }

# --- Core log: a burst IP and a slow IP, each 6 events (threshold 5 -> flag at 6) ---
# 203.0.113.42: 6 events within 25 seconds    -> inside a 5-minute window.
# 203.0.113.99: 6 events 10 minutes apart     -> never 6 inside any 5-minute window.
CORE="$TMP_DIR/core.log"; : > "$CORE"
for s in 00 05 10 15 20 25; do tline "Jan  2 10:00:$s" "1$s" 203.0.113.42 "5$s"; done >> "$CORE"
for m in 00 10 20 30 40 50; do tline "Jan  2 10:$m:00" "2$m" 203.0.113.99 "6$m"; done >> "$CORE"

# --- 1. Cumulative (no --window): traditional timestamps do not block counting ---
./portvakten.sh -f "$CORE" -t 5 > "$OUT" 2>&1
assert_has 'cumulative burst' '203.0.113.42' 'cumulative: burst flagged (traditional stamps counted)'
assert_has 'cumulative slow'  '203.0.113.99' 'cumulative: slow flagged (traditional stamps counted)'

# --- 2. --window 5: burst flagged, slow NOT flagged ---
# This pair has teeth: if parse_syslog did not work, the burst would have no parseable
# timestamps and so could never be window-flagged either. The burst flagging here only
# happens when the traditional stamps are actually parsed into the window.
./portvakten.sh -f "$CORE" -t 5 --window 5 > "$OUT" 2>&1
assert_has   'window burst' '203.0.113.42' 'window: burst flagged (syslog stamps parsed into window)'
assert_lacks 'window slow'  '203.0.113.99' 'window: slow trickle not flagged'

# --- 3. Exact window edge (threshold 3, window 1 => 4 events within 60s) ---
EDGE="$TMP_DIR/edge.log"
{ tline "Jan  2 10:00:00" 3000 203.0.113.60 1
  tline "Jan  2 10:00:20" 3001 203.0.113.60 2
  tline "Jan  2 10:00:40" 3002 203.0.113.60 3
  tline "Jan  2 10:01:00" 3003 203.0.113.60 4; } > "$EDGE"   # span == 60s, inside the window
./portvakten.sh -f "$EDGE" -t 3 --window 1 > "$OUT" 2>&1
assert_has 'edge in' '203.0.113.60' 'edge: 4 events across exactly 60s are flagged'
EDGE2="$TMP_DIR/edge2.log"
{ tline "Jan  2 10:00:00" 3000 203.0.113.61 1
  tline "Jan  2 10:00:20" 3001 203.0.113.61 2
  tline "Jan  2 10:00:40" 3002 203.0.113.61 3
  tline "Jan  2 10:01:01" 3003 203.0.113.61 4; } > "$EDGE2"  # span == 61s, outside the window
./portvakten.sh -f "$EDGE2" -t 3 --window 1 > "$OUT" 2>&1
assert_lacks 'edge out' '203.0.113.61' 'edge: 4 events across 61s are not flagged'

# --- 4. Zero-padded day ("Jan 02") parses the same as space-padded ("Jan  2") ---
PAD="$TMP_DIR/pad.log"
{ tline "Jan 02 09:00:00" 4000 203.0.113.70 1
  tline "Jan 02 09:00:05" 4001 203.0.113.70 2
  tline "Jan 02 09:00:10" 4002 203.0.113.70 3
  tline "Jan 02 09:00:15" 4003 203.0.113.70 4; } > "$PAD"
./portvakten.sh -f "$PAD" -t 3 --window 1 > "$OUT" 2>&1
assert_has 'zero pad' '203.0.113.70' 'zero-padded day (Jan 02) is parsed and windowed'

# --- 5. New Year rollover: no year in the format, so Dec 31 is read as the prior year ---
# With now = 2027-01-03, "Dec 31 23:59:xx" rolls back to 2026 and "Jan  1 00:00:05" stays
# 2027, giving a ~65s chronological span across the boundary -> 4 events flag at t3 w5.
NY="$TMP_DIR/ny.log"
{ tline "Dec 31 23:59:00" 5000 203.0.113.90 1
  tline "Dec 31 23:59:10" 5001 203.0.113.90 2
  tline "Dec 31 23:59:20" 5002 203.0.113.90 3
  tline "Jan  1 00:00:05" 5003 203.0.113.90 4; } > "$NY"
./portvakten.sh -f "$NY" -t 3 --window 5 > "$OUT" 2>&1
assert_has 'rollover' '203.0.113.90' 'New Year rollover: Dec 31 -> Jan 1 span windowed correctly'

# --- 6. Un-parseable timestamp: skipped for windowing, still counted cumulatively ---
# 203.0.113.55: two good stamps 5s apart, then a bad month ("Zzz") line. At threshold 2,
# cumulative sees 3 events (>2, flagged). Under --window 1 only the two good stamps are in
# the window (2, not >2), so it is NOT window-flagged. This also has teeth against a too-
# loose month check: if "Zzz" were accepted, the window would see 3 events and flag.
BAD="$TMP_DIR/bad.log"
{ tline "Jan  2 10:00:00" 6000 203.0.113.55 1
  tline "Jan  2 10:00:05" 6001 203.0.113.55 2
  tline "Zzz  2 10:00:10" 6002 203.0.113.55 3; } > "$BAD"
./portvakten.sh -f "$BAD" -t 2 > "$OUT" 2>&1
assert_has 'bad cumulative' '203.0.113.55' 'bad month: still counted cumulatively (flagged at t2)'
./portvakten.sh -f "$BAD" -t 2 --window 1 > "$OUT" 2>&1
assert_lacks 'bad window' '203.0.113.55' 'bad month: skipped for windowing (not window-flagged)'

# --- 7. --format csv and --stats reflect the windowed set with traditional stamps ---
./portvakten.sh -f "$CORE" -t 5 --window 5 --format csv > "$OUT" 2>&1
assert_has 'csv burst' '203.0.113.42,6,0,6,0,true'  'window+csv: burst row flagged=true'
assert_has 'csv slow'  '203.0.113.99,6,0,6,0,false' 'window+csv: slow row flagged=false'
./portvakten.sh -f "$CORE" -t 5 --window 5 --stats > "$OUT" 2>&1
assert_has   'stats burst' '[!] 203.0.113.42'        'window+stats: burst in the flagged list'
assert_lacks 'stats slow'  '[!] 203.0.113.99'        'window+stats: slow not in the flagged list'
assert_has   'stats total' 'Total attempts:      12' 'window+stats: slow still counted in the total'

# --- 8. Teeth: a mutant that drops the syslog branch must fail the windowed burst ---
# Prove the suite depends on parse_syslog: with the traditional-format branch of
# event_epoch() neutered, the burst has no parseable timestamps and must NOT window-flag.
MUT="$TMP_DIR/mutant.sh"
# shellcheck disable=SC2016  # $1/$2/$3 are awk field refs inside the script, kept literal
sed 's/return parse_syslog(\$1, \$2, \$3)/return -1/' portvakten.sh > "$MUT"
chmod +x "$MUT"
"$MUT" -f "$CORE" -t 5 --window 5 > "$OUT" 2>&1
assert_lacks 'mutant' '203.0.113.42' 'teeth: mutant without syslog parsing does not window-flag the burst'

# --- Summary ---
echo ""
if [ ${#FAILURES[@]} -eq 0 ]; then
    echo "All syslog tests passed."
    exit 0
else
    echo "${#FAILURES[@]} syslog test(s) failed:"
    printf '  - %s\n' "${FAILURES[@]}"
    exit 1
fi
