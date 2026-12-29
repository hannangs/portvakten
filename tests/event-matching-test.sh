#!/bin/bash
#
# Regression tests for Portvakten SSH auth-event matching and the unchanged
# from<ip>port log-injection guard. Uses RFC 5737 documentation IPs only.
set -euo pipefail
export LC_ALL=C

if [ -d /tmp/opencode ] && [ -w /tmp/opencode ]; then
    TMP_ROOT=/tmp/opencode
else
    TMP_ROOT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_ROOT/portvakten-events.XXXXXX")"
FOLLOW_PID=""

cleanup() {
    # Stop any follow-mode process, then remove only our own temp files.
    if [ -n "$FOLLOW_PID" ]; then
        kill "$FOLLOW_PID" 2>/dev/null || true
        wait "$FOLLOW_PID" 2>/dev/null || true
    fi
    rm -f -- "${TMP_DIR:?}"/*
    rmdir -- "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
THRESHOLD=5
OUT="$TMP_DIR/detector.out"
FAILURES=()

pass() { echo "[PASS] $1"; }
fail() { FAILURES+=("$1"); echo "[FAIL] $1"; }

# Write $2 copies of a line template (%%N%% = line number, %%PORT%% = port).
write_lines() {
    local out="$1" count="$2" template="$3" i line
    : > "$out"
    for (( i=1; i<=count; i++ )); do
        line="${template//%%N%%/$i}"
        line="${line//%%PORT%%/$((40000 + i))}"
        printf '%s\n' "$line" >> "$out"
    done
}

run_detector() {
    ./portvakten.sh -f "$1" -t "$THRESHOLD" "${@:2}" > "$OUT" 2>&1
}

assert_flagged() {
    if grep -qF "Suspected attacker: $1 " "$OUT"; then
        pass "$2"
    else
        fail "$2"
    fi
}

assert_not_flagged() {
    if grep -qF "Suspected attacker: $1 " "$OUT"; then
        fail "$2"
    else
        pass "$2"
    fi
}

assert_error_exit1() {
    local desc="$1" status=0
    shift
    "$@" > "$OUT" 2>&1 || status=$?
    if [ "$status" -eq 1 ] && grep -q '^\[ERROR\]' "$OUT"; then
        pass "$desc"
    else
        fail "$desc (exit=$status)"
    fi
}

echo "=== Event-matching regression tests (threshold $THRESHOLD) ==="

# 1. "Invalid user ... from ..." lines alone must be counted by default.
LOG_INVALID="$TMP_DIR/invalid-user.log"
write_lines "$LOG_INVALID" 6 \
    'Dec 25 10:00:%%N%% host sshd[1201]: Invalid user admin from 203.0.113.10 port %%PORT%%'
run_detector "$LOG_INVALID"
assert_flagged 203.0.113.10 'Invalid user ... from lines above -t are counted by default'

# 2. [preauth] disconnect lines alone must be ignored unless -p is set.
LOG_PREAUTH="$TMP_DIR/preauth.log"
{
    for (( i=1; i<=3; i++ )); do
        printf 'Dec 25 10:01:0%d host sshd[1301]: Received disconnect from 203.0.113.20 port %d:11: Bye Bye [preauth]\n' "$i" "$((40000 + i * 2 - 1))"
        printf 'Dec 25 10:01:0%d host sshd[1301]: Disconnected from 203.0.113.20 port %d [preauth]\n' "$i" "$((40000 + i * 2))"
    done
    # No "from <ip> port" structure -> skipped by extract_ip() even with -p.
    printf 'Dec 25 10:01:04 host sshd[1301]: Connection closed by 203.0.113.20 port 40099 [preauth]\n'
} > "$LOG_PREAUTH"
run_detector "$LOG_PREAUTH"
assert_not_flagged 203.0.113.20 '[preauth] lines are ignored without --include-preauth'
run_detector "$LOG_PREAUTH" --include-preauth
assert_flagged 203.0.113.20 '[preauth] lines are counted with --include-preauth'
run_detector "$LOG_PREAUTH" -p
assert_flagged 203.0.113.20 'short flag -p enables [preauth] lines'

# 3. Injection regression: fake IP in username / disconnect-reason fields.
LOG_INJ_USER="$TMP_DIR/inject-username.log"
write_lines "$LOG_INJ_USER" 7 \
    'Dec 25 10:02:%%N%% host sshd[1401]: Invalid user from 203.0.113.99 from 203.0.113.30 port %%PORT%%'
run_detector "$LOG_INJ_USER" --include-preauth
assert_flagged 203.0.113.30 'injection (Invalid user username): real source flagged'
assert_not_flagged 203.0.113.99 'injection (Invalid user username): fake IP NOT flagged'

# 3b. Harder injection: the fake IP in the username ALSO carries a trailing
# "port", which passes a naive single-match (?= port ) guard. extract_ip must
# still pick the real source, i.e. the last "from <IP> port" field sshd appends.
LOG_INJ_PORT="$TMP_DIR/inject-username-port.log"
write_lines "$LOG_INJ_PORT" 7 \
    'Dec 25 10:02:%%N%% host sshd[1402]: Invalid user x from 192.0.2.99 port 22 from 203.0.113.31 port %%PORT%%'
run_detector "$LOG_INJ_PORT"
assert_flagged 203.0.113.31 'injection (fake "from IP port" in username): real source flagged'
assert_not_flagged 192.0.2.99 'injection (fake "from IP port" in username): fake IP NOT flagged'

LOG_INJ_REASON="$TMP_DIR/inject-reason.log"
write_lines "$LOG_INJ_REASON" 7 \
    'Dec 25 10:03:%%N%% host sshd[1501]: Received disconnect from 203.0.113.40 port %%PORT%%:11: reason from 203.0.113.98 [preauth]'
run_detector "$LOG_INJ_REASON" -p
assert_flagged 203.0.113.40 'injection ([preauth] disconnect reason): real source flagged'
assert_not_flagged 203.0.113.98 'injection ([preauth] disconnect reason): fake IP NOT flagged'

# 3c. Harder reason injection: on disconnect lines the real "from IP port" is
# FIRST and the client-influenced reason carries a fake "from IP port" AFTER it,
# so a blanket "last match" rule would pick the fake. extract_ip must take the
# real (first) source on disconnect lines.
LOG_INJ_REASON_PORT="$TMP_DIR/inject-reason-port.log"
write_lines "$LOG_INJ_REASON_PORT" 7 \
    'Dec 25 10:05:%%N%% host sshd[1601]: Received disconnect from 203.0.113.41 port %%PORT%%:11: reason from 192.0.2.98 port 22 [preauth]'
run_detector "$LOG_INJ_REASON_PORT" -p
assert_flagged 203.0.113.41 'injection (disconnect reason with fake "from IP port"): real source flagged'
assert_not_flagged 192.0.2.98 'injection (disconnect reason with fake "from IP port"): fake IP NOT flagged'

# 3d. Branch-flip bypass: a disconnect keyword planted in the USERNAME must not
# flip the line-type branch to "first". The keyword only counts in sshd's own
# event position (right after "sshd[pid]: "), so this stays a username line and
# the real source is still taken last.
LOG_INJ_FLIP="$TMP_DIR/inject-branch-flip.log"
write_lines "$LOG_INJ_FLIP" 7 \
    'Dec 25 10:07:%%N%% host sshd[1801]: Invalid user Received disconnect from 192.0.2.99 port 22 from 203.0.113.31 port %%PORT%%'
run_detector "$LOG_INJ_FLIP"
assert_flagged 203.0.113.31 'injection (disconnect keyword in username): real source flagged'
assert_not_flagged 192.0.2.99 'injection (disconnect keyword in username): fake IP NOT flagged'

# 3e. Deeper branch-flip: a fake "sshd[pid]: Received disconnect" planted in the
# username must not flip the branch either. The decision reads only the message
# after the FIRST real "sshd[pid]: " prefix, so a planted prefix later is inert.
LOG_INJ_PREFIX="$TMP_DIR/inject-fake-prefix.log"
write_lines "$LOG_INJ_PREFIX" 7 \
    'Dec 25 10:08:%%N%% host sshd[1801]: Invalid user x sshd[9999]: Received disconnect from 192.0.2.99 port 22 from 203.0.113.31 port %%PORT%%'
run_detector "$LOG_INJ_PREFIX"
assert_flagged 203.0.113.31 'injection (fake sshd[pid]: in username): real source flagged'
assert_not_flagged 192.0.2.99 'injection (fake sshd[pid]: in username): fake IP NOT flagged'

# 4. Successful logins never increment counts, even when mixed with failures.
LOG_ACCEPTED="$TMP_DIR/accepted.log"
write_lines "$LOG_ACCEPTED" 7 \
    'Dec 25 10:04:%%N%% host sshd[1601]: Accepted password for root from 203.0.113.50 port %%PORT%% ssh2'
run_detector "$LOG_ACCEPTED" --include-preauth
assert_not_flagged 203.0.113.50 'Accepted password lines are never counted (even with -p)'

LOG_PUBLICKEY="$TMP_DIR/publickey.log"
write_lines "$LOG_PUBLICKEY" 7 \
    'Dec 25 10:04:%%N%% host sshd[1601]: Accepted publickey for root from 203.0.113.51 port %%PORT%% ssh2'
run_detector "$LOG_PUBLICKEY" --include-preauth
assert_not_flagged 203.0.113.51 'Accepted publickey lines are never counted (even with -p)'

LOG_MIXED="$TMP_DIR/mixed.log"
{
    for (( i=1; i<=4; i++ )); do
        printf 'Dec 25 10:04:1%d host sshd[1602]: Invalid user root from 203.0.113.52 port %d\n' "$i" "$((41000 + i))"
        printf 'Dec 25 10:04:2%d host sshd[1602]: Accepted password for root from 203.0.113.52 port %d ssh2\n' "$i" "$((42000 + i))"
    done
} > "$LOG_MIXED"
run_detector "$LOG_MIXED" --include-preauth
assert_not_flagged 203.0.113.52 'Accepted password lines do not increment Invalid user counts'

# 4b. Detection-suppression: a crafted "Accepted ..." placed in an attacker's
# username must not stop a real Failed-password attempt from being counted.
# is_ssh_auth_event classifies by sshd's message, not attacker-controlled text.
LOG_SUPPRESS="$TMP_DIR/suppress-username.log"
write_lines "$LOG_SUPPRESS" 7 \
    'Dec 25 10:09:%%N%% host sshd[2001]: Failed password for invalid user Accepted password from 203.0.113.70 port %%PORT%% ssh2'
run_detector "$LOG_SUPPRESS"
assert_flagged 203.0.113.70 'suppression: "Accepted ..." in a username does not hide a Failed-password attacker'

# 5. Existing checks still pass.
run_detector test-auth.log
assert_flagged 203.0.113.42 'existing check: test-auth.log flags 203.0.113.42'
assert_flagged 192.0.2.55 'existing check: test-auth.log flags 192.0.2.55'
assert_not_flagged 198.51.100.7 'existing check: test-auth.log does not flag 198.51.100.7'
assert_error_exit1 'existing check: missing log file exits 1' ./portvakten.sh -f missing.log
assert_error_exit1 'existing check: non-numeric threshold exits 1' ./portvakten.sh -t abc -f test-auth.log

# 5b. Modern OpenSSH logs per-connection auth under "sshd-session[pid]:" instead of
# "sshd[pid]:". The prefix anchor must accept both, or every line on a current host
# is skipped and nothing is ever detected.
LOG_SESSION_INVALID="$TMP_DIR/session-invalid.log"
write_lines "$LOG_SESSION_INVALID" 6 \
    'Dec 25 10:10:%%N%% nalle-pi sshd-session[2100]: Invalid user admin from 203.0.113.80 port %%PORT%%'
run_detector "$LOG_SESSION_INVALID"
assert_flagged 203.0.113.80 'sshd-session prefix: Invalid user lines are detected'

LOG_SESSION_FAILED="$TMP_DIR/session-failed.log"
write_lines "$LOG_SESSION_FAILED" 6 \
    'Dec 25 10:11:%%N%% nalle-pi sshd-session[2101]: Failed password for root from 203.0.113.81 port %%PORT%% ssh2'
run_detector "$LOG_SESSION_FAILED"
assert_flagged 203.0.113.81 'sshd-session prefix: Failed password lines are detected'

# The injection guard must still hold under the sshd-session prefix: a planted
# "sshd-session[...]:" in a username cannot shift the parse off sshd's real first prefix.
LOG_SESSION_INJ="$TMP_DIR/session-injection.log"
write_lines "$LOG_SESSION_INJ" 6 \
    'Dec 25 10:12:%%N%% nalle-pi sshd-session[1]: Invalid user x sshd-session[9]: Received disconnect from 192.0.2.99 port 22 from 203.0.113.82 port %%PORT%%'
run_detector "$LOG_SESSION_INJ"
assert_flagged 203.0.113.82 'sshd-session prefix: injection still resolves to the real last IP'
assert_not_flagged 192.0.2.99 'sshd-session prefix: planted fake IP is not flagged'

# 6. --follow uses the same predicate as one-time mode.
LOG_FOLLOW="$TMP_DIR/follow.log"
FOLLOW_OUT="$TMP_DIR/follow.out"
: > "$LOG_FOLLOW"
./portvakten.sh -f "$LOG_FOLLOW" -t 2 --follow > "$FOLLOW_OUT" 2>&1 &
FOLLOW_PID=$!
sleep 0.3
{
    for (( i=1; i<=3; i++ )); do
        printf 'Dec 25 10:05:0%d host sshd[1701]: Invalid user admin from 203.0.113.60 port %d\n' "$i" "$((43000 + i))"
        printf 'Dec 25 10:05:0%d host sshd[1701]: Accepted password for root from 203.0.113.61 port %d ssh2\n' "$i" "$((44000 + i))"
        printf 'Dec 25 10:05:0%d host sshd[1701]: Disconnected from 203.0.113.62 port %d [preauth]\n' "$i" "$((45000 + i))"
    done
} >> "$LOG_FOLLOW"
for (( i=0; i<30; i++ )); do
    if grep -qF 'Suspected attacker: 203.0.113.60 ' "$FOLLOW_OUT"; then break; fi
    sleep 0.1
done
OUT="$FOLLOW_OUT"
assert_flagged 203.0.113.60 '--follow shares predicate: Invalid user lines flagged'
assert_not_flagged 203.0.113.61 '--follow: Accepted password lines never flagged'
assert_not_flagged 203.0.113.62 '--follow without -p: [preauth] lines ignored'
kill "$FOLLOW_PID" 2>/dev/null || true
wait "$FOLLOW_PID" 2>/dev/null || true
FOLLOW_PID=""

: > "$LOG_FOLLOW"
./portvakten.sh -f "$LOG_FOLLOW" -t 2 --follow -p > "$FOLLOW_OUT" 2>&1 &
FOLLOW_PID=$!
sleep 0.3
for (( i=1; i<=3; i++ )); do
    printf 'Dec 25 10:06:0%d host sshd[1702]: Disconnected from 203.0.113.62 port %d [preauth]\n' "$i" "$((46000 + i))" >> "$LOG_FOLLOW"
done
for (( i=0; i<30; i++ )); do
    if grep -qF 'Suspected attacker: 203.0.113.62 ' "$FOLLOW_OUT"; then break; fi
    sleep 0.1
done
OUT="$FOLLOW_OUT"
assert_flagged 203.0.113.62 '--follow with -p: [preauth] lines counted'
kill "$FOLLOW_PID" 2>/dev/null || true
wait "$FOLLOW_PID" 2>/dev/null || true
FOLLOW_PID=""

echo ""
if [ "${#FAILURES[@]}" -eq 0 ]; then
    echo "[PASS] All event-matching tests passed."
    exit 0
fi
echo "[FAIL] ${#FAILURES[@]} check(s) failed."
# Clean up explicitly here so the EXIT trap does not have to run on this path.
cleanup
trap - EXIT
exit 1
