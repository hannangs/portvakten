#!/bin/bash
#
# Tests for --enrich (AbuseIPDB reputation lookups). The network call is replaced by a
# PV_ABUSE_FETCH stub returning canned JSON, so these run fully offline with no API key:
# text annotation of flagged lines, abuse fields in json and columns in csv/tsv,
# non-flagged left null/blank, graceful handling of a failed lookup, --stats annotation,
# the default (no --enrich) left untouched, and the validation errors. Uses the modern
# sshd-session prefix and RFC 5737 / RFC 3849 documentation ranges.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-enrich.XXXXXX")"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() { rm -f -- "${TMP_DIR:?}"/*; rmdir -- "$TMP_DIR" 2>/dev/null || true; }
trap cleanup EXIT
# Scope Portvakten's own temp files (reputation/flag tables) into our dir, so the
# leftover-file check below is not a global /tmp scan.
export TMPDIR="$TMP_DIR"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
OUT="$TMP_DIR/out"
FAILURES=()
pass() { echo "[PASS] $1"; }
fail() { FAILURES+=("$1"); echo "[FAIL] $1"; }
assert_has()   { if grep -qF "$2" "$OUT"; then pass "$3"; else fail "$3"; fi; }
assert_lacks() { if grep -qF "$2" "$OUT"; then fail "$3"; else pass "$3"; fi; }

if ! command -v jq >/dev/null 2>&1; then
    echo "[SKIP] enrich tests (jq not available)"
    exit 0
fi

# Canned AbuseIPDB responses: two known flagged IPs, a default for anything else.
STUB="$TMP_DIR/stub.sh"
cat > "$STUB" <<'STUBEOF'
#!/bin/sh
case "$1" in
  203.0.113.9)    echo '{"data":{"abuseConfidenceScore":100,"totalReports":1523,"countryCode":"NL"}}' ;;
  203.0.113.10)   echo '{"data":{"abuseConfidenceScore":100,"totalReports":900,"countryCode":"NL"}}' ;;
  198.51.100.8)   echo '{"data":{"abuseConfidenceScore":100,"totalReports":50,"countryCode":"CN"}}' ;;
  203.0.113.20)   echo '{"data":{"abuseConfidenceScore":100,"totalReports":10,"countryCode":"ZA"}}' ;;
  203.0.113.21)   echo '{"data":{"abuseConfidenceScore":100,"totalReports":10,"countryCode":"AR"}}' ;;
  2001:db8:aa::7) echo '{"data":{"abuseConfidenceScore":65,"totalReports":42,"countryCode":"DE"}}' ;;
  *)              echo '{"data":{"abuseConfidenceScore":0,"totalReports":0,"countryCode":"ZZ"}}' ;;
esac
STUBEOF
chmod +x "$STUB"
# A stub whose lookups always fail (API error object), to exercise the failure path.
FAILSTUB="$TMP_DIR/failstub.sh"
printf '#!/bin/sh\necho %s\n' "'{\"errors\":[{\"detail\":\"rate limited\"}]}'" > "$FAILSTUB"
chmod +x "$FAILSTUB"

# Log: a flagged IPv4 (6 attempts), a flagged IPv6 (7), and an under-threshold IP (2).
L="$TMP_DIR/en.log"
: > "$L"
for i in 1 2 3 4 5 6; do printf '2027-01-02T10:00:%02d+01:00 h sshd-session[1%d]: Invalid user admin from 203.0.113.9 port 10%d\n' "$i" "$i" "$i" >> "$L"; done
for i in 1 2 3 4 5 6 7; do printf '2027-01-02T10:01:%02d+01:00 h sshd-session[2%d]: Invalid user root from 2001:db8:aa::7 port 20%d\n' "$i" "$i" "$i" >> "$L"; done
for i in 1 2; do printf '2027-01-02T10:02:%02d+01:00 h sshd-session[3%d]: Invalid user x from 198.51.100.7 port 30%d\n' "$i" "$i" "$i" >> "$L"; done

run() { PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 "$@" > "$OUT" 2>&1; }

# --- 1. Text: flagged lines annotated; under-threshold IP not listed ---
run --enrich
assert_has 'text v4 annot' '[!] Suspected attacker: 203.0.113.9  (6 attempts)  [abuse 100%, 1523 reports, NL]' 'text: IPv4 flagged line annotated'
assert_has 'text v6 annot' '[!] Suspected attacker: 2001:db8:aa::7  (7 attempts)  [abuse 65%, 42 reports, DE]'   'text: IPv6 flagged line annotated'
assert_lacks 'text under'  '198.51.100.7' 'text: under-threshold IP not in the flagged list'

# --- 2. JSON: abuse fields on flagged records, null on the non-flagged one ---
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --format json --enrich > "$OUT" 2>&1
assert_has 'json v4 fields' '"ip": "203.0.113.9", "attempts": 6, "failed": 0, "invalid": 6, "preauth": 0, "flagged": true, "abuse_score": 100, "abuse_reports": 1523, "abuse_country": "NL"' 'json: flagged IPv4 record carries abuse fields'
assert_has 'json unflag null' '"ip": "198.51.100.7", "attempts": 2, "failed": 0, "invalid": 2, "preauth": 0, "flagged": false, "abuse_score": null, "abuse_reports": null, "abuse_country": null' 'json: non-flagged record has null abuse fields'
if PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --format json --enrich | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
    pass 'json: enriched output is well-formed JSON'
else
    fail 'json: enriched output is well-formed JSON'
fi

# --- 3. CSV/TSV: three extra columns, blank for the non-flagged IP ---
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --format csv --enrich > "$OUT" 2>&1
assert_has 'csv header' 'ip,attempts,failed,invalid,preauth,flagged,abuse_score,abuse_reports,abuse_country' 'csv: header has the three abuse columns'
assert_has 'csv v4 row' '203.0.113.9,6,0,6,0,true,100,1523,NL' 'csv: flagged row carries abuse values'
assert_has 'csv unflag'  '198.51.100.7,2,0,2,0,false,,,'        'csv: non-flagged row has blank abuse cells'
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --format tsv --enrich > "$OUT" 2>&1
tsv_row="$(printf '203.0.113.9\t6\t0\t6\t0\ttrue\t100\t1523\tNL')"
assert_has 'tsv v4 row' "$tsv_row" 'tsv: flagged row carries tab-separated abuse values'

# --- 4. Without --enrich the default output is untouched ---
./portvakten.sh -f "$L" -t 5 > "$OUT" 2>&1
assert_lacks 'no-enrich text' 'abuse' 'default: no abuse annotation without --enrich'
./portvakten.sh -f "$L" -t 5 --format csv > "$OUT" 2>&1
assert_lacks 'no-enrich csv' 'abuse_score' 'default: no abuse columns without --enrich'

# --- 5. --stats flagged list is annotated too ---
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --stats --enrich > "$OUT" 2>&1
assert_has 'stats annot' '[!] 203.0.113.9  (6 attempts)  [abuse 100%, 1523 reports, NL]' 'stats: flagged list annotated'
assert_has 'stats still summary' 'Total attempts:' 'stats: the rest of the report is still present'

# --- 6. A failed lookup is marked unknown and never aborts the run ---
PV_ABUSE_FETCH="$FAILSTUB" ./portvakten.sh -f "$L" -t 5 --enrich > "$OUT" 2>&1
assert_has 'fail text' '[abuse: lookup failed]' 'failure: flagged line shows lookup failed'
rc=0; PV_ABUSE_FETCH="$FAILSTUB" ./portvakten.sh -f "$L" -t 5 --enrich >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then pass 'failure: run still exits 0'; else fail "failure: run still exits 0 (rc=$rc)"; fi
PV_ABUSE_FETCH="$FAILSTUB" ./portvakten.sh -f "$L" -t 5 --format json --enrich > "$OUT" 2>&1
assert_has 'fail json null' '"ip": "203.0.113.9", "attempts": 6, "failed": 0, "invalid": 6, "preauth": 0, "flagged": true, "abuse_score": null, "abuse_reports": null, "abuse_country": null' 'failure: json abuse fields are null'

# --- 7. Validation ---
assert_reject() { # label ; runs WITHOUT the stub so the real key/curl checks apply
    local label="$1"; shift
    local rc=0
    ( unset ABUSEIPDB_API_KEY PV_ABUSE_FETCH; ./portvakten.sh -f "$L" "$@" >"$TMP_DIR/so" 2>"$TMP_DIR/se" ) || rc=$?
    if [ "$rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se" && [ ! -s "$TMP_DIR/so" ]; then pass "$label"; else fail "$label"; fi
}
assert_reject 'reject: --enrich with no API key' -t 5 --enrich
assert_reject 'reject: --enrich with --follow'   -t 5 --enrich --follow

# --- 8. Discovery-pass failure exits 1, not a silent enriched exit 0 ---
# The flagged-IP discovery awk is guarded like the render pass: a shim makes that awk
# (the one with fmt=csv) fail, and we assert exit 1 + [ERROR] + no success output,
# rather than an exit-0 report with every reputation field silently null.
realawk=$(command -v awk)
SHIMDIR="$TMP_DIR/awkshim-disc"; mkdir -p "$SHIMDIR"
{
    printf '#!/bin/sh\n'
    # shellcheck disable=SC2016  # literal $@/$a are meant for the generated shim, not here
    printf 'for a in "$@"; do case "$a" in fmt=csv) echo "discovery awk forced failure" >&2; exit 2;; esac; done\n'
    printf 'exec %s "$@"\n' "$realawk"
} > "$SHIMDIR/awk"
chmod +x "$SHIMDIR/awk"
disc_rc=0
PATH="$SHIMDIR:$PATH" PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --format json --enrich >"$TMP_DIR/so" 2>"$TMP_DIR/se" || disc_rc=$?
if [ "$disc_rc" -eq 1 ] && grep -q '\[ERROR\]' "$TMP_DIR/se" && [ ! -s "$TMP_DIR/so" ]; then
    pass 'discovery failure: exits 1 with [ERROR] and no success output'
else
    fail "discovery failure: exits 1 with [ERROR] and no success output (rc=$disc_rc)"
fi
rm -rf "$SHIMDIR"

# --- 9. Country breakdown (--stats and json, --enrich only) ---
# On the main log: 203.0.113.9 -> NL (6), 2001:db8:aa::7 -> DE (7); sorted by attempts.
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$L" -t 5 --stats --enrich > "$OUT" 2>&1
assert_has 'cc header' '[*] Flagged by country:'     'country: breakdown section present in --stats'
assert_has 'cc de'     'DE: 7 attempts from 1 IP'    'country: DE line (one IP, sorted first by attempts)'
assert_has 'cc nl'     'NL: 6 attempts from 1 IP'    'country: NL line'
# Without --enrich there is no country section (no country data to aggregate).
./portvakten.sh -f "$L" -t 5 --stats > "$OUT" 2>&1
assert_lacks 'cc none' 'Flagged by country' 'country: no breakdown without --enrich'
# Aggregation across two IPs in one country, and the json countries array.
CCLOG="$TMP_DIR/cc.log"; : > "$CCLOG"
for i in 1 2 3 4 5 6;       do printf '2027-01-02T11:00:%02d+01:00 h sshd-session[4%d]: Invalid user a from 203.0.113.9 port 40%d\n'  "$i" "$i" "$i" >> "$CCLOG"; done
for i in 1 2 3 4 5 6 7 8;   do printf '2027-01-02T11:01:%02d+01:00 h sshd-session[5%d]: Invalid user a from 203.0.113.10 port 50%d\n' "$i" "$i" "$i" >> "$CCLOG"; done
for i in 1 2 3 4 5 6 7;     do printf '2027-01-02T11:02:%02d+01:00 h sshd-session[6%d]: Invalid user a from 198.51.100.8 port 60%d\n' "$i" "$i" "$i" >> "$CCLOG"; done
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$CCLOG" -t 5 --stats --enrich > "$OUT" 2>&1
assert_has 'cc agg nl' 'NL: 14 attempts from 2 IPs' 'country: two IPs in one country aggregated'
assert_has 'cc agg cn' 'CN: 7 attempts from 1 IP'   'country: single-IP country line'
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$CCLOG" -t 5 --format json --enrich > "$OUT" 2>&1
assert_has 'cc json' '"countries": [{"code": "NL", "ips": 2, "attempts": 14}, {"code": "CN", "ips": 1, "attempts": 7}]' 'country: json countries array (sorted by attempts)'
# Failed lookups group under "??".
PV_ABUSE_FETCH="$FAILSTUB" ./portvakten.sh -f "$L" -t 5 --stats --enrich > "$OUT" 2>&1
assert_has 'cc unknown' '??: 13 attempts from 2 IPs' 'country: failed lookups grouped as ??'
# Tie-break: equal attempts sort by country code ascending (AR before ZA).
TIELOG="$TMP_DIR/tie.log"; : > "$TIELOG"
for i in 1 2 3 4 5 6; do printf '2027-01-02T12:00:%02d+01:00 h sshd-session[7%d]: Invalid user a from 203.0.113.20 port 70%d\n' "$i" "$i" "$i" >> "$TIELOG"; done
for i in 1 2 3 4 5 6; do printf '2027-01-02T12:01:%02d+01:00 h sshd-session[8%d]: Invalid user a from 203.0.113.21 port 80%d\n' "$i" "$i" "$i" >> "$TIELOG"; done
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$TIELOG" -t 5 --format json --enrich > "$OUT" 2>&1
assert_has 'cc tie' '"countries": [{"code": "AR", "ips": 1, "attempts": 6}, {"code": "ZA", "ips": 1, "attempts": 6}]' 'country: equal attempts tie-break by code ascending'
# No flagged IPs: the country section shows (none), like the usernames section.
NONELOG="$TMP_DIR/none.log"; : > "$NONELOG"
for i in 1 2; do printf '2027-01-02T12:02:%02d+01:00 h sshd-session[9%d]: Invalid user a from 203.0.113.9 port 90%d\n' "$i" "$i" "$i" >> "$NONELOG"; done
PV_ABUSE_FETCH="$STUB" ./portvakten.sh -f "$NONELOG" -t 5 --stats --enrich > "$OUT" 2>&1
assert_has 'cc none hdr'  '[*] Flagged by country:' 'country: header present when nothing flagged'
# Scope the "(none)" check to the country section, since the empty suspected-attackers
# list also prints "(none)" and would otherwise make this pass on the unfixed code.
cc_section=$(sed -n '/\[\*\] Flagged by country:/,/\[\*\] Top usernames tried:/p' "$OUT")
if grep -qF '(none)' <<< "$cc_section"; then
    pass 'country: shows (none) when nothing flagged'
else
    fail 'country: shows (none) when nothing flagged'
fi

# --- 10. No leftover reputation/flag temp files (scoped to our TMPDIR) ---
leftover=$(find "$TMP_DIR" -maxdepth 1 \( -name 'portvakten-rep.*' -o -name 'portvakten-flag.*' \) 2>/dev/null | wc -l)
if [ "$leftover" -eq 0 ]; then
    pass 'cleanup: no leftover reputation/flag temp files'
else
    fail 'cleanup: no leftover reputation/flag temp files'
fi

# --- Summary ---
echo ""
if [ ${#FAILURES[@]} -eq 0 ]; then
    echo "All enrich tests passed."
    exit 0
else
    echo "${#FAILURES[@]} enrich test(s) failed:"
    printf '  - %s\n' "${FAILURES[@]}"
    exit 1
fi
