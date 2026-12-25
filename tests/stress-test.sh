#!/bin/bash
#
# Stress-test harness for Portvakten.
# Generates a large synthetic auth log using documentation IP ranges only
# (RFC 5737), runs the detector, and verifies that only attacker IPs are flagged.
set -euo pipefail
export LC_ALL=C

# --- Defaults (override with flags or environment) ---
TOTAL_LINES="${STRESS_LINES:-50000}"
THRESHOLD="${STRESS_THRESHOLD:-5}"
NORMAL_PER_RANGE=200
ATTACKER_IPS=("203.0.113.11" "203.0.113.12" "203.0.113.13" "203.0.113.14" "203.0.113.15")
FAKE_IPS=("203.0.113.201" "203.0.113.202" "203.0.113.203" "203.0.113.204"
          "203.0.113.205" "203.0.113.206" "203.0.113.207" "203.0.113.208")
USERS=(root admin kali guest)

# --- Options ---
show_help() {
    cat <<HELP
Portvakten stress-test harness

Usage: ./tests/stress-test.sh [OPTIONS]

Options:
  -n, --lines <count>      Synthetic log lines to generate (default: 50000)
  -t, --threshold <count>  Threshold passed to Portvakten (default: 5)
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
        -h|--help) show_help; exit 0 ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# --- Validate configuration before creating anything ---
if ! [[ "$TOTAL_LINES" =~ ^[1-9][0-9]*$ ]] || ! [[ "$THRESHOLD" =~ ^[1-9][0-9]{0,8}$ ]]; then
    echo "[ERROR] Lines must be a positive integer and threshold 1..999999999." >&2
    exit 1
fi

NORMAL_IPS=()
for (( octet=1; octet<=NORMAL_PER_RANGE; octet++ )); do
    NORMAL_IPS+=("192.0.2.$octet" "198.51.100.$octet")
done
NORMAL_LINES=$(( ${#NORMAL_IPS[@]} * (THRESHOLD - 1) ))
MIN_LINES=$(( NORMAL_LINES + ${#ATTACKER_IPS[@]} * (THRESHOLD + 1) ))
if [ "$TOTAL_LINES" -lt "$MIN_LINES" ]; then
    echo "[ERROR] Need at least $MIN_LINES lines for threshold $THRESHOLD (got $TOTAL_LINES)." >&2
    exit 1
fi

# --- Temp files are always removed, including on failure or interrupt ---
if [ -d /tmp/opencode ]; then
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

# --- Generate synthetic log: normals below threshold, attackers above it ---
echo "[*] Generating $TOTAL_LINES synthetic log lines (threshold $THRESHOLD)..."
seq_no=0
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
            # Plant a fake "from <ip>" in the username field of a few lines.
            # The real source IP still follows the final "from ... port " field.
            if [ "$idx" -lt "${#FAKE_IPS[@]}" ] && [ "$try" -eq 1 ]; then
                printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for invalid user from %s from %s port %d ssh2\n' \
                    "$hhmm" "$ss" "$pid" "${FAKE_IPS[$idx]}" "$ip" "$port"
            else
                printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for %s from %s port %d ssh2\n' \
                    "$hhmm" "$ss" "$pid" "$user" "$ip" "$port"
            fi
        done
    done

    remaining=$((TOTAL_LINES - seq_no))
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
            printf 'Dec 25 09:%02d:%02d host sshd[%d]: Failed password for %s from %s port %d ssh2\n' \
                "$hhmm" "$ss" "$pid" "$user" "$ip" "$port"
        done
    done
} > "$TMP_LOG"

# --- Run Portvakten and measure elapsed time ---
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

start_ns=$(date +%s%N)
if ! ./portvakten.sh -f "$TMP_LOG" -t "$THRESHOLD" > "$TMP_OUT" 2>&1; then
    echo "[FAIL] portvakten.sh exited with an error; captured output:" >&2
    cat "$TMP_OUT" >&2
    exit 1
fi
end_ns=$(date +%s%N)
elapsed="$(awk -v s="$start_ns" -v e="$end_ns" 'BEGIN {printf "%.3f", (e - s) / 1e9}')"
echo "[*] Portvakten run time: ${elapsed}s"

# --- Collect flagged IPs and compare with the expected / forbidden sets ---
awk '/^\[!\] Suspected attacker: / {print $4}' "$TMP_OUT" | sort -u > "$FLAGGED"
printf '%s\n' "${ATTACKER_IPS[@]}" | sort -u > "$EXPECTED"
printf '%s\n' "${NORMAL_IPS[@]}" | sort -u > "$NORMALS"
printf '%s\n' "${FAKE_IPS[@]}" | sort -u > "$INJECTED"

FAILURES=()
attacker_flagged=$(comm -12 "$EXPECTED" "$FLAGGED" | wc -l)
normal_flagged=$(comm -12 "$NORMALS" "$FLAGGED" | wc -l)
fake_flagged=$(comm -12 "$INJECTED" "$FLAGGED" | wc -l)
missing="$(comm -23 "$EXPECTED" "$FLAGGED")"
unexpected="$(comm -13 "$EXPECTED" "$FLAGGED")"

if [ "$attacker_flagged" -ne "${#ATTACKER_IPS[@]}" ]; then
    FAILURES+=("Only $attacker_flagged/${#ATTACKER_IPS[@]} attacker IPs flagged; missing: ${missing:-none}")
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

# --- Summary ---
echo ""
echo "=== Stress test summary ==="
echo " Log lines:    $seq_no"
echo " Threshold:    $THRESHOLD"
echo " Run time:     ${elapsed}s"
echo " Attackers:    $attacker_flagged/${#ATTACKER_IPS[@]} flagged (expected all)"
echo " Normal IPs:   $normal_flagged/${#NORMAL_IPS[@]} flagged (expected 0)"
echo " Injected IPs: $fake_flagged/${#FAKE_IPS[@]} flagged (expected 0)"
if [ "${#FAILURES[@]}" -eq 0 ]; then
    echo "[PASS] All stress-test assertions passed."
    exit 0
fi

echo "[FAIL] ${#FAILURES[@]} assertion(s) failed:"
for failure in "${FAILURES[@]}"; do
    echo "  - $failure"
done
echo " Captured Portvakten output:"
cat "$TMP_OUT"
cleanup
trap - EXIT
exit 1
