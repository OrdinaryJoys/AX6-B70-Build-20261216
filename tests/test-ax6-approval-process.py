#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wait for child process status, using only children started by this test."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from unittest.mock import patch

assert __debug__
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/guard-net"))
import verify_approval as v


def test_status():
    ok = [sys.executable, "-IB", "-c", "pass"]
    rejected = 0
    linux = sys.platform == "linux"
    with tempfile.TemporaryDirectory() as d:
        assert v._verified(ok, d)
        for body in ["raise SystemExit(2)", "import time;time.sleep(4)"]:
            try:
                assert not v._verified(ok[:-1] + [body], d, 0.09)
            except subprocess.TimeoutExpired:
                assert not linux
            rejected += 1
        prior = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            assert not v._verified(ok, d)
            rejected += 1
        finally:
            signal.signal(signal.SIGCHLD, prior)
        if linux:
            assert v.wait_supported()
            with patch.object(v.time, "clock_gettime_ns", return_value=0):
                assert not v.wait_supported()
            with patch.object(v.signal, "getsignal", return_value=signal.SIG_IGN):
                assert not v.wait_supported()
            before = len(os.listdir("/proc/self/fd"))
            for method, err in [(os.pidfd_open, OSError), (os.waitid, ChildProcessError)]:
                with patch.object(os, method.__name__, side_effect=err):
                    try:
                        v._verified(ok, d)
                    except err:
                        rejected += 1
                    else:
                        raise AssertionError("missing process evidence")
            original = os.waitid
            for broken in ("absent", "identity", "signal", "rc"):

                def alter(*args):
                    r = original(*args)
                    assert r and r.si_status == 0 and r.si_code == os.CLD_EXITED
                    if broken == "absent":
                        return None
                    return os.waitid_result(
                        (
                            r.si_pid + int(broken == "identity"),
                            r.si_uid,
                            r.si_signo,
                            int(broken == "rc"),
                            os.CLD_KILLED if broken == "signal" else r.si_code,
                        )
                    )

                with patch.object(os, "waitid", alter):
                    assert not v._verified(ok, d)
                    rejected += 1

            class Ambiguous:
                def register(self, fd, mask):
                    self.fd = fd

                def poll(self, _):
                    return [(self.fd, v.select.POLLHUP)]

            with patch.object(v.select, "poll", Ambiguous):
                assert not v._verified(ok, d)
                rejected += 1
            assert len(os.listdir("/proc/self/fd")) == before
            try:
                os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                pass
            else:
                raise AssertionError("leftover child")
        assert v._verified(ok, d)
    print("APPROVAL_PROCESS", rejected, "expected refusals", 2, "confirmed exits")


if __name__ == "__main__":
    test_status()
