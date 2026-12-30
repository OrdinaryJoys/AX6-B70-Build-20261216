# SPDX-License-Identifier: GPL-2.0-only
"""Detached usign approvals. The supervisor pins executable and public keys."""
import base64
import os
import select
import signal
import sys
import time
import subprocess
import tempfile
from pathlib import Path


def public_id(blob):
    if type(blob) is not bytes or len(blob) > 512:
        raise ValueError('public key')
    lines = blob.split(b'\n')
    if len(lines) != 3 or not lines[0].startswith(b'untrusted comment: ') or lines[-1]:
        raise ValueError('public format')
    key = base64.b64decode(lines[1], validate=True)
    if len(key) != 42 or key[:2] != b'Ed':
        raise ValueError('public type')
    return key[10:]


def wait_supported():
    """Verify the runtime API used for supervised Linux children."""
    return (sys.platform == 'linux'
            and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and all(hasattr(os, name) for name in (
                'pidfd_open', 'P_PIDFD', 'waitid', 'WNOWAIT', 'WNOHANG', 'CLD_EXITED', 'WEXITED'))
            and time.clock_gettime_ns(time.CLOCK_BOOTTIME) > 0)


def _verified(command, directory, timeout=3.0):
    """Wait for this exact verifier. Never accept an ambiguous or already reaped exit."""
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        return False
    with subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env={'LC_ALL': 'C'}) as proc:
        try:
            if sys.platform != 'linux':
                return proc.wait(timeout=timeout) == 0
            clock = time.CLOCK_BOOTTIME
            end = time.clock_gettime(clock) + timeout
            fd = os.pidfd_open(proc.pid)
            try:
                poll = select.poll()
                poll.register(fd, select.POLLIN)
                left = end - time.clock_gettime(clock)
                if left <= 0 or poll.poll(int(left * 1000)) != [(fd, select.POLLIN)]:
                    return False
                # Observe status *before* Popen.wait. It can translate an ECHILD
                # into success. Never make an authorization decision from that.
                result = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOWAIT | os.WNOHANG)
                return bool(result and result.si_pid == proc.pid
                            and result.si_code == os.CLD_EXITED and result.si_status == 0
                            and proc.wait(timeout=0) == 0 and time.clock_gettime(clock) < end)
            finally:
                os.close(fd)
        finally:
            if proc.poll() is None:
                proc.kill()


def verifier(program, policy, witness):
    if public_id(policy) == public_id(witness):
        raise ValueError('independent keys required')
    command = tuple(program)
    if not command or not Path(command[0]).is_absolute():
        raise ValueError('pinned verifier required')

    def verify(role, message, signature):
        if role not in ('policy', 'witness'):
            return False
        if type(signature) is not bytes or not 1 <= len(signature) <= 512:
            return False
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d/'public').write_bytes(policy if role == 'policy' else witness)
            (d/'signed').write_bytes(message)
            (d/'sig').write_bytes(signature)
            return _verified([*command, '-V', '-p', 'public', '-m', 'signed', '-x', 'sig'], d)
    return verify
