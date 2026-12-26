#!/bin/bash
#
# Stress-test harness for Portvakten.
# Generates a large synthetic auth log using documentation IP ranges only
# (RFC 5737), runs the detector, and verifies that only attacker IPs are flagged
# with their exact per-IP attempt counts.
set -euo pipefail
export LC_ALL=C

# --- Defaults (override with flags or environment) ---
TOTAL_LINES="${STRESS_LINES:-50000}"
THRESHOLD="${STRESS_THRESHOLD:-5}"
SIZE_LIST=""
NORMAL_PER_RANGE=200
ATTACKER_IPS=("203.0.113.11" "203.0.113.12" "203.0.113.13" "203.0.113.14" "203.0.113.15")
# One fake IP must appear on more than THRESHOLD lines, otherwise a detector that
# naively extracts every "from <ip>" would still never flag it.
FAKE_IPS=("203.0.113.201")
USERS=(root admin kali guest)

# --- Options ---
show_help() {
    cat <<HELP
Portvakten stress-test harness

Usage: ./tests/stress-test.sh [OPTIONS]

Options:
  -n, --lines <count>      Synthetic log lines to generate (default: 50000)
  -t, --threshold <count>  Threshold passed to Portvakten (default: 5)
      --sizes "<a b ...>"  Run the full generate + detect + assert cycle for
                           each space-separated size (overrides -n/STRESS_LINES)
  -h, --help               Show this help text and exit

Environment: STRESS_LINES and STRESS_THRESHOLD set the defaults above.
HELP
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -n|--lines)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            TOTAL_LINES="$2"; shift 2
            ;;
        -t|--threshold)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            THRESHOLD="$2"; shift 2
            ;;
        --sizes)
            if [ $# -lt 2 ]; then
                echo "[ERROR] Option $1 requires a value." >&2
                exit 1
            fi
            SIZE_LIST="$2"; shift 2
            ;;
        -h|--help) show_help; exit 0 ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# --- Validate configuration before creating anything ---
if ! [[ "$THRESHOLD" =~ ^[1-9][0-9]{0,8}$ ]]; then
    echo "[ERROR] Threshold must be an integer in 1..999999999." >&2
    exit 1
fi

NORMAL_IPS=()
for (( octet=1; octet<=NORMAL_PER_RANGE; octet++ )); do
    NORMAL_IPS+=("192.0.2.$octet" "198.51.100.$octet")
done
NORMAL_LINES=$(( ${#NORMAL_IPS[@]} * (THRESHOLD - 1) ))
INJECTED_LINES=$((THRESHOLD + 5))
MIN_LINES=$(( NORMAL_LINES + ${#ATTACKER_IPS[@]} * (THRESHOLD + 1) + INJECTED_LINES ))

if [ -n "$SIZE_LIST" ]; then
    read -r -a SIZES <<< "$SIZE_LIST"
    if [ "${#SIZES[@]}" -eq 0 ]; then
        echo "[ERROR] --sizes requires at least one size." >&2
        exit 1
    fi
else
    SIZES=("$TOTAL_LINES")
fi
for size in "${SIZES[@]}"; do
    if ! [[ "$size" =~ ^[1-9][0-9]{0,8}$ ]]; then
        echo "[ERROR] Line counts must be integers in 1..999999999 (got '$size')." >&2
        exit 1
    fi
    if [ "$size" -lt "$MIN_LINES" ]; then
        echo "[ERROR] Need at least $MIN_LINES lines for threshold $THRESHOLD (got $size)." >&2
        exit 1
    fi
done

# --- Temp files are always removed, including on failure or interrupt ---
if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-stress.XXXXXX")"
TMP_LOG="$TMP_DIR/stress-auth.log"
TMP_OUT="$TMP_DIR/portvakten.out"
FLAGGED="$TMP_DIR/flagged.txt"
EXPECTED="$TMP_DIR/expected.txt"
NORMALS="$TMP_DIR/normals.txt"
INJECTED="$TMP_DIR/injected.txt"

cleanup() {
    # Remove only the files created by this harness, then its empty directory.
    rm -f -- "$TMP_LOG" "$TMP_OUT" "$FLAGGED" "$EXPECTED" "$NORMALS" "$INJECTED"
    rmdir -- "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Elapsed times in the same order as SIZES, for the multi-size summary table.
RUN_TIMES=()

# --- One full generate + detect + assert cycle for a single log size ---
# Returns 0 on pass and 1 on any failed assertion; prints per-size details.
run_size() {
    local size="$1"
    local -A EXPECTED_COUNTS=()
    local -A ACTUAL_COUNTS=()
    local FAILURES=()
    local seq_no=0 injected=0 count_ok=0
    local idx a ip try hhmm ss pid port user base extra share remaining
    local start_ns end_ns elapsed line expected_count actual_count

    # --- Generate synthetic log: normals below threshold, attackers above it ---
    echo "[*] Generating $size synthetic log lines (threshold $THRESHOLD)..."
    {
        for (( idx=0; idx<${#NORMAL_IPS[@]}; idx++ )); do
            ip="${NORMAL_IPS[$idx]}"
            for (( try=1; try<THRESHOLD; try++ )); do
                seq_no=$((seq_no + 1))
                hhmm=$((seq_no / 60 % 60))
                ss=$((seq_no % 60))
                pid=$((1000 + seq_no % 5000))
                port=$((40000 + seq_no % 20000))
                user="${USERS[$((seq_no % ${#USERS[@]}))]}"
                printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for %s from %s port %d ssh2\n' \
                    "$hhmm" "$ss" "$pid" "$user" "$ip" "$port"
            done
        done

        remaining=$((size - seq_no))
        base=$((remaining / ${#ATTACKER_IPS[@]}))
        extra=$((remaining % ${#ATTACKER_IPS[@]}))
        for (( a=0; a<${#ATTACKER_IPS[@]}; a++ )); do
            share=$((base + (a < extra ? 1 : 0)))
            ip="${ATTACKER_IPS[$a]}"
            for (( try=1; try<=share; try++ )); do
                seq_no=$((seq_no + 1))
                hhmm=$((seq_no / 60 % 60))
                ss=$((seq_no % 60))
                pid=$((1000 + seq_no % 5000))
                port=$((40000 + seq_no % 20000))
                user="${USERS[$((seq_no % ${#USERS[@]}))]}"
                # Plant one fake "from <ip>" in the username field of more than
                # THRESHOLD attacker lines. The real source IP still follows the
                # final "from ... port " field, so the log-injection guard must
                # ignore the fake IP even though it appears often enough to alert.
                if [ "$injected" -lt "$INJECTED_LINES" ]; then
                    printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for invalid user from %s from %s port %d ssh2\n' \
                        "$hhmm" "$ss" "$pid" "${FAKE_IPS[0]}" "$ip" "$port"
                    injected=$((injected + 1))
                else
                    printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for %s from %s port %d ssh2\n' \
                        "$hhmm" "$ss" "$pid" "$user" "$ip" "$port"
                fi
                # Independent ground truth: count every generated line whose REAL
                # source is this attacker, including the injection lines above.
                # Never derived from Portvakten's output or from extract_ip.
                EXPECTED_COUNTS["$ip"]=$(( ${EXPECTED_COUNTS["$ip"]:-0} + 1 ))
            done
        done
    } > "$TMP_LOG"
    [ "$seq_no" -eq "$size" ] && [ "$injected" -eq "$INJECTED_LINES" ]

    # --- Run Portvakten and measure elapsed time ---
    start_ns=$(date +%s%N)
    if ! ./portvakten.sh -f "$TMP_LOG" -t "$THRESHOLD" > "$TMP_OUT" 2>&1; then
        echo "[FAIL] portvakten.sh exited with an error (size $size); captured output:" >&2
        cat "$TMP_OUT" >&2
        return 1
    fi
    end_ns=$(date +%s%N)
    elapsed="$(awk -v s="$start_ns" -v e="$end_ns" 'BEGIN {printf "%.3f", (e - s) / 1e9}')"
    RUN_TIMES+=("$elapsed")
    echo "[*] Size $size: Portvakten run time: ${elapsed}s"

    # --- Parse reported counts from Portvakten's output ---
    # Output format: "[!] Suspected attacker: <ip>  (<n> [failed ]attempts)"
    while IFS= read -r line; do
        if [[ "$line" =~ ^\[!\]\ Suspected\ attacker:\ ([0-9.]+)[[:space:]]+\(([0-9]+)[[:space:]]+(failed[[:space:]]+)?attempts\) ]]; then
            ACTUAL_COUNTS["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
        fi
    done < "$TMP_OUT"

    # --- Collect flagged IPs and compare with the expected / forbidden sets ---
    awk '/^\[!\] Suspected attacker: / {print $4}' "$TMP_OUT" | sort -u > "$FLAGGED"
    printf '%s\n' "${ATTACKER_IPS[@]}" | sort -u > "$EXPECTED"
    printf '%s\n' "${NORMAL_IPS[@]}" | sort -u > "$NORMALS"
    printf '%s\n' "${FAKE_IPS[@]}" | sort -u > "$INJECTED"

    local expected_total attacker_flagged normal_flagged fake_flagged missing unexpected
    expected_total=$(wc -l < "$EXPECTED")
    attacker_flagged=$(comm -12 "$EXPECTED" "$FLAGGED" | wc -l)
    normal_flagged=$(comm -12 "$NORMALS" "$FLAGGED" | wc -l)
    fake_flagged=$(comm -12 "$INJECTED" "$FLAGGED" | wc -l)
    missing="$(comm -23 "$EXPECTED" "$FLAGGED")"
    unexpected="$(comm -13 "$EXPECTED" "$FLAGGED")"

    if [ "$attacker_flagged" -ne "$expected_total" ]; then
        FAILURES+=("Only $attacker_flagged/$expected_total attacker IPs flagged; missing: ${missing:-none}")
    fi
    if [ "$normal_flagged" -ne 0 ]; then
        FAILURES+=("$normal_flagged normal IP(s) incorrectly flagged: $(comm -12 "$NORMALS" "$FLAGGED" | tr '\n' ' ')")
    fi
    if [ "$fake_flagged" -ne 0 ]; then
        FAILURES+=("$fake_flagged injected fake IP(s) incorrectly flagged: $(comm -12 "$INJECTED" "$FLAGGED" | tr '\n' ' ')")
    fi
    if [ -n "$unexpected" ]; then
        FAILURES+=("Unexpected IP(s) in output: $(printf '%s' "$unexpected" | tr '\n' ' ')")
    fi

    # --- Exact per-IP count assertion: ground truth vs reported counts ---
    for ip in "${ATTACKER_IPS[@]}"; do
        expected_count="${EXPECTED_COUNTS["$ip"]:-0}"
        actual_count="${ACTUAL_COUNTS["$ip"]:-0}"
        if [ "$actual_count" -eq "$expected_count" ]; then
            count_ok=$((count_ok + 1))
        else
            FAILURES+=("Count mismatch for $ip: expected $expected_count, actual $actual_count")
        fi
    done

    # --- Per-size summary ---
    echo ""
    echo "=== Stress test summary (size $size) ==="
    echo " Log lines:    $seq_no"
    echo " Threshold:    $THRESHOLD"
    echo " Run time:     ${elapsed}s"
    echo " Attackers:    $attacker_flagged/$expected_total flagged (expected all)"
    echo " Exact counts: $count_ok/${#ATTACKER_IPS[@]} attacker IPs matched"
    echo " Normal IPs:   $normal_flagged/${#NORMAL_IPS[@]} flagged (expected 0)"
    echo " Injected IPs: $fake_flagged/${#FAKE_IPS[@]} flagged (expected 0; $injected injected lines)"
    if [ "${#FAILURES[@]}" -eq 0 ]; then
        echo "[PASS] All stress-test assertions passed (size $size)."
        return 0
    fi

    echo "[FAIL] ${#FAILURES[@]} assertion(s) failed (size $size):"
    for failure in "${FAILURES[@]}"; do
        echo "  - $failure"
    done
    echo " Captured Portvakten output:"
    cat "$TMP_OUT"
    return 1
}

# --- Run one size by default, or one cycle per size with --sizes ---
# Clean up explicitly on normal exit paths; the EXIT trap still covers errors
# and interrupts.
if [ "${#SIZES[@]}" -eq 1 ]; then
    if run_size "${SIZES[0]}"; then
        cleanup
        trap - EXIT
        exit 0
    fi
    cleanup
    trap - EXIT
    exit 1
fi

echo "[*] Running stress test for ${#SIZES[@]} sizes: ${SIZES[*]}"
RESULTS=()
OVERALL=0
for size in "${SIZES[@]}"; do
    if run_size "$size"; then
        RESULTS+=("PASS")
    else
        RESULTS+=("FAIL")
        OVERALL=1
    fi
done

echo ""
echo "=== Multi-size summary ==="
printf ' %-10s %-10s %-10s\n' "Size" "Run time" "Result"
for (( i=0; i<${#SIZES[@]}; i++ )); do
    printf ' %-10s %-10s %-10s\n' "${SIZES[$i]}" "${RUN_TIMES[$i]:-n/a}" "${RESULTS[$i]}"
done
echo ""
if [ "$OVERALL" -eq 0 ]; then
    echo "[PASS] All sizes passed exact-count and injection assertions."
else
    echo "[FAIL] One or more sizes failed; see details above."
fi
cleanup
trap - EXIT
exit "$OVERALL"
