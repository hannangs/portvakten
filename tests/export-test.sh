#!/bin/bash
#
# Tests for --format csv/tsv/json structured export: the per-IP records (ip,
# attempts, failed, invalid, preauth, flagged), all-IPs scope, the flagged column,
# per-type counts, banner suppression, JSON validity and summary, interaction with
# --skip-prefix, and rejection of a bad format or --format with --follow. Uses the
# modern sshd-session prefix and RFC 5737 / RFC 3849 documentation ranges.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-export.XXXXXX")"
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

# A log with known per-type counts at threshold 5 (with --include-preauth):
#   203.0.113.9   : 2 failed (real user) + 3 invalid + 1 preauth = 6  -> flagged true
#   198.51.100.7  : 2 invalid                                    = 2  -> flagged false
#   2001:db8:aa::7: 7 invalid                                    = 7  -> flagged true
# Totals: 15 attempts, 3 unique IPs, 2 over threshold; failed 2, invalid 12, preauth 1.
L="$TMP_DIR/mixed.log"
: > "$L"
printf '%s\n' \
'2026-12-30T10:00:01+01:00 h sshd-session[1]: Failed password for bob from 203.0.113.9 port 101' \
'2026-12-30T10:00:02+01:00 h sshd-session[2]: Failed password for bob from 203.0.113.9 port 102' \
'2026-12-30T10:00:03+01:00 h sshd-session[3]: Invalid user admin from 203.0.113.9 port 103' \
'2026-12-30T10:00:04+01:00 h sshd-session[4]: Invalid user admin from 203.0.113.9 port 104' \
'2026-12-30T10:00:05+01:00 h sshd-session[5]: Invalid user admin from 203.0.113.9 port 105' \
'2026-12-30T10:00:06+01:00 h sshd-session[6]: Received disconnect from 203.0.113.9 port 106:11: Bye [preauth]' \
'2026-12-30T10:00:07+01:00 h sshd-session[7]: Invalid user root from 198.51.100.7 port 107' \
'2026-12-30T10:00:08+01:00 h sshd-session[8]: Invalid user root from 198.51.100.7 port 108' \
>> "$L"
for i in 1 2 3 4 5 6 7; do
    printf '2026-12-30T10:01:%02d+01:00 h sshd-session[2%d]: Invalid user admin from 2001:db8:aa::7 port 20%d\n' "$i" "$i" "$i" >> "$L"
done

# --- 1. CSV: header, per-type counts, flagged column, all-IPs scope ---
./portvakten.sh -f "$L" -t 5 -p --format csv > "$OUT" 2>&1
assert_has 'csv header'    'ip,attempts,failed,invalid,preauth,flagged' 'csv: header row present'
assert_has 'csv mixed'     '203.0.113.9,6,2,3,1,true'                   'csv: per-type counts and flagged=true correct'
assert_has 'csv under'     '198.51.100.7,2,0,2,0,false'                 'csv: under-threshold IP present with flagged=false'
assert_has 'csv v6'        '2001:db8:aa::7,7,0,7,0,true'                'csv: IPv6 source row correct'
assert_lacks 'csv nobanner' '======'                                   'csv: banner is suppressed'
# Exactly header + 3 data rows, nothing else.
if [ "$(wc -l < "$OUT")" -eq 4 ]; then pass 'csv: exactly one header + three data rows'; else fail 'csv: exactly one header + three data rows'; fi

# --- 2. TSV: tab-separated header and rows ---
./portvakten.sh -f "$L" -t 5 -p --format tsv > "$OUT" 2>&1
tsv_header="$(printf 'ip\tattempts\tfailed\tinvalid\tpreauth\tflagged')"
tsv_row="$(printf '203.0.113.9\t6\t2\t3\t1\ttrue')"
assert_has 'tsv header' "$tsv_header" 'tsv: tab-separated header present'
assert_has 'tsv row'    "$tsv_row"    'tsv: tab-separated data row correct'
assert_lacks 'tsv nocomma' '203.0.113.9,6'                             'tsv: fields are not comma-separated'

# --- 3. JSON: validity, summary, attack types, a source record ---
./portvakten.sh -f "$L" -t 5 -p --format json > "$OUT" 2>&1
assert_has 'json summary'  '"summary": {"total_attempts": 15, "unique_source_ips": 3, "over_threshold": 2}' 'json: summary totals correct'
assert_has 'json types'    '"attack_types": {"failed": 2, "invalid": 12, "preauth": 1}'                    'json: attack-type totals correct'
assert_has 'json rec flag' '{"ip": "203.0.113.9", "attempts": 6, "failed": 2, "invalid": 3, "preauth": 1, "flagged": true}'  'json: flagged source record correct'
assert_has 'json rec unfl' '{"ip": "198.51.100.7", "attempts": 2, "failed": 0, "invalid": 2, "preauth": 0, "flagged": false}' 'json: under-threshold record has flagged=false'
assert_has 'json logfile'  "\"logfile\": \"$L\""                       'json: logfile path included'
assert_lacks 'json nobanner' '======'                                  'json: banner is suppressed'
if command -v python3 >/dev/null 2>&1; then
    if ./portvakten.sh -f "$L" -t 5 -p --format json | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
        pass 'json: output parses as well-formed JSON'
    else
        fail 'json: output parses as well-formed JSON'
    fi
else
    echo "[SKIP] json well-formedness (python3 not available)"
fi

# --- 4. Export honours --skip-prefix (filtered IP absent from the records) ---
./portvakten.sh -f "$L" -t 5 -p --format csv --skip-prefix 203.0.113.0/24 > "$OUT" 2>&1
assert_lacks 'skip csv drop' '203.0.113.9'   'export+skip-prefix: filtered IP absent from csv'
assert_has   'skip csv keep' '198.51.100.7'  'export+skip-prefix: other IPs still present'
./portvakten.sh -f "$L" -t 5 -p --format json --skip-prefix 2001:db8:aa::/64 > "$OUT" 2>&1
assert_lacks 'skip json drop' '"ip": "2001:db8:aa::7"' 'export+skip-prefix: filtered IPv6 absent from json'

# --- 5. Without --include-preauth, preauth lines are not counted ---
./portvakten.sh -f "$L" -t 5 --format csv > "$OUT" 2>&1
assert_has 'nopreauth' '203.0.113.9,5,2,3,0,false' 'no -p: preauth line not counted (5 attempts, preauth 0, under threshold)'

# --- 6. Format validation ---
assert_exit1_err() { # label args...
    local label="$1"; shift
    local rc=0
    ./portvakten.sh -f "$L" "$@" >"$TMP_DIR/so" 2>"$TMP_DIR/se" || rc=$?
    if [ "$rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se"; then pass "$label"; else fail "$label"; fi
}
assert_exit1_err 'reject: unknown format'        -t 5 --format bogus
assert_exit1_err 'reject: format needs a value'  -t 5 --format
assert_exit1_err 'reject: format json + follow'  -t 5 --format json --follow
assert_exit1_err 'reject: format csv + follow'   -t 5 --format csv --follow
# A structured error must not leak onto stdout (which a pipe would capture).
./portvakten.sh -f "$L" -t 5 --format bogus >"$TMP_DIR/so" 2>/dev/null || true
if [ ! -s "$TMP_DIR/so" ]; then pass 'reject: nothing written to stdout on bad format'; else fail 'reject: nothing written to stdout on bad format'; fi

# --- 7. --format text is the default behaviour (banner present, flagged list) ---
./portvakten.sh -f "$L" -t 5 -p --format text > "$OUT" 2>&1
assert_has 'text banner'  'PORTVAKTEN'                      'text: --format text keeps the human banner'
assert_has 'text flagged' 'Suspected attacker: 203.0.113.9' 'text: --format text still lists flagged attackers'

# --- Summary ---
echo ""
if [ ${#FAILURES[@]} -eq 0 ]; then
    echo "All export tests passed."
    exit 0
else
    echo "${#FAILURES[@]} export test(s) failed:"
    printf '  - %s\n' "${FAILURES[@]}"
    exit 1
fi
