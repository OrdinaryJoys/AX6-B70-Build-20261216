"""Offline continuity check. The two arguments must come from independent custody.

Consumes a public policy only, never a private key or device configuration.
This check cannot sign, advance a checkpoint, verify its origin, or authorize actions.
"""
from pathlib import Path
import hashlib
import re
import runpy
import signal
import sys

parse = runpy.run_path(str(Path(__file__).with_name('policy.py')))['parse']


def check(raw, epoch, pinned_digest):
    if not re.fullmatch(r'[1-9]|[12][0-9]|3[0-2]', epoch):
        return 'INVALID_HOLD'
    if not re.fullmatch(r'[0-9a-f]{64}', pinned_digest):
        return 'INVALID_HOLD'
    try:
        next_epoch, state = parse(raw)
    except ValueError:
        return 'INVALID_HOLD'
    actual = next_epoch - 1
    if not actual:
        return 'INVALID_HOLD'
    expected = int(epoch)
    if actual < expected:
        return 'STALE_HOLD'
    prefix = b''.join(raw.splitlines(keepends=True)[:expected + 1])
    if hashlib.sha256(prefix).hexdigest() != pinned_digest:
        return 'DIVERGED_HOLD'
    if actual > expected:
        return 'UNCONFIRMED_HOLD'
    if state != 'active':
        return 'REVOKED_HOLD'
    return 'CHECKPOINT_MATCH'


def main(argv):
    if len(argv) != 2:
        return 64
    signal.alarm(3)
    try:
        verdict = check(sys.stdin.buffer.read(8193), *argv)
    except OSError:
        return 74
    signal.alarm(0)
    print(verdict)
    return 0 if verdict == 'CHECKPOINT_MATCH' else 77


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
