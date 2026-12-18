#!/bin/sh
# B83 RT-08: one bounded net-apply flock across OpenClash init and ZT helpers.
# Static contract plus a real cross-process contention test using the helpers'
# extracted lock functions. Uses util-linux flock when present; on hosts without
# it (macOS) it installs a tiny fcntl.flock Python shim for the test only.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
BYPASS="$ROOT/AX6-IPQ/files/usr/bin/ax6-openclash-zerotier-bypass"
RECONCILE="$ROOT/AX6-IPQ/files/usr/sbin/ax6-zerotier-reconcile"
HOOK="$ROOT/.github/scripts/inject-openclash-zerotier-hook.sh"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ax6-net-apply-lock.XXXXXX")
holder=
cleanup_test() {
    status=$?
    trap - EXIT HUP INT TERM
    : > "$TMP/release" 2>/dev/null || true
    if [ -n "$holder" ]; then
        i=0
        while kill -0 "$holder" 2>/dev/null && [ "$i" -lt 50 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        kill "$holder" 2>/dev/null || true
        wait "$holder" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup_test EXIT HUP INT TERM

# Static contract: both helpers use the unified path and bounded flock only.
for f in "$BYPASS" "$RECONCILE"; do
    grep -Fq 'AX6_NET_APPLY_LOCK_FILE' "$f"
    grep -Fq '/var/lock/ax6-net-apply.lock' "$f"
    grep -Fq 'flock -n 7' "$f"
    if grep -Fq 'lock "$LOCK_FILE"' "$f"; then
        echo "RT-08: $(basename "$f") still uses the unbounded lock utility" >&2
        exit 1
    fi
    if grep -Fq 'command -v lock' "$f"; then
        echo "RT-08: $(basename "$f") still probes for the unbounded lock utility" >&2
        exit 1
    fi
done
grep -Fq 'AX6_NET_APPLY_LOCK_HELD="${ax6_apply_lock_held:-0}"' "$HOOK"
grep -Fq '/usr/bin/ax6-openclash-zerotier-bypass' "$HOOK"

# Extract the real acquire_lock/release_lock bodies from both helpers so the
# contention test runs the shipped implementation, not a copy.
{
    printf '%s\n' 'log_error() { :; }'
    sed -n '/^acquire_lock() {$/,/^}$/p' "$BYPASS"
    sed -n '/^release_lock() {$/,/^}$/p' "$BYPASS"
} > "$TMP/bypass-lock.sh"
{
    printf '%s\n' 'log_error() { :; }'
    sed -n '/^acquire_lock() {$/,/^}$/p' "$RECONCILE"
    sed -n '/^release_lock() {$/,/^}$/p' "$RECONCILE"
} > "$TMP/reconcile-lock.sh"
for f in "$TMP/bypass-lock.sh" "$TMP/reconcile-lock.sh"; do
    grep -Fq 'acquire_lock()' "$f"
    grep -Fq 'release_lock()' "$f"
    grep -Fq 'flock -n 7' "$f"
done

cat > "$TMP/lock-runner.sh" <<'SH'
#!/bin/sh
set -u
src=$1
LOCK_FILE=$2
LOCK_TRIES=${LOCK_TRIES:-1}
LOCK_HELD=0
. "$src"
acquire_lock
rc=$?
if [ "$rc" -eq 0 ] && [ "$LOCK_HELD" -eq 1 ]; then
    release_lock
fi
exit "$rc"
SH

# util-linux flock exists on the Linux CI; macOS has none, so use fcntl.flock
# from Python for this isolation test only.
if ! command -v flock >/dev/null 2>&1; then
    mkdir -p "$TMP/bin"
    cat > "$TMP/bin/flock" <<'PY'
#!/usr/bin/env python3
import fcntl
import sys

if len(sys.argv) != 3 or sys.argv[1] not in ('-n', '-u'):
    sys.exit(64)
fd = int(sys.argv[2])
try:
    if sys.argv[1] == '-n':
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
except OSError:
    sys.exit(1)
PY
    chmod 755 "$TMP/bin/flock"
    PATH="$TMP/bin:$PATH"
    export PATH
fi
command -v flock >/dev/null 2>&1 || {
    echo 'test-ax6-net-apply-lock: SKIP (no flock available)'
    echo 'test-ax6-net-apply-lock: PASS'
    exit 0
}

SHARED="$TMP/ax6-net-apply.lock"
# Holder: the same exclusive flock an OpenClash apply (fd 8) or a reconciler
# cycle (fd 7) takes; the file description is per process. A sentinel loop
# (instead of a long-lived sleep child) lets the lock release cleanly because
# no child survives the shell with the inherited fd.
( exec 8>>"$SHARED"; flock -n 8 || exit 90; : > "$TMP/held"
  while [ ! -e "$TMP/release" ]; do sleep 0.1; done ) &
holder=$!
i=0
while [ ! -e "$TMP/held" ] && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
[ -e "$TMP/held" ] || { echo 'RT-08 contention holder did not acquire the lock' >&2; exit 1; }

# Both helpers must observe the shared lock as busy and their bounded wait
# (LOCK_TRIES=1 attempted once) must fail cleanly.
if sh "$TMP/lock-runner.sh" "$TMP/bypass-lock.sh" "$SHARED"; then
    echo 'RT-08 bypass acquired the shared lock while it was held' >&2
    exit 1
fi
if sh "$TMP/lock-runner.sh" "$TMP/reconcile-lock.sh" "$SHARED"; then
    echo 'RT-08 reconciler acquired the shared lock while it was held' >&2
    exit 1
fi

# A caller that already holds the shared lock must be able to invoke either
# helper's lock path without self-deadlock: OpenClash init passes
# AX6_NET_APPLY_LOCK_HELD=1; the reconciler passes AX6_ZT_LOCK_HELD=1.
AX6_NET_APPLY_LOCK_HELD=1 sh "$TMP/lock-runner.sh" "$TMP/bypass-lock.sh" "$SHARED"
AX6_NET_APPLY_LOCK_HELD=1 sh "$TMP/lock-runner.sh" "$TMP/reconcile-lock.sh" "$SHARED"
AX6_ZT_LOCK_HELD=1 sh "$TMP/lock-runner.sh" "$TMP/bypass-lock.sh" "$SHARED"
AX6_ZT_LOCK_HELD=1 sh "$TMP/lock-runner.sh" "$TMP/reconcile-lock.sh" "$SHARED"

# Release the holder; both helpers acquire and release the shared lock again.
: > "$TMP/release"
wait "$holder" 2>/dev/null || true
holder=
sh "$TMP/lock-runner.sh" "$TMP/bypass-lock.sh" "$SHARED"
sh "$TMP/lock-runner.sh" "$TMP/reconcile-lock.sh" "$SHARED"

echo 'test-ax6-net-apply-lock: PASS'
