# SPDX-License-Identifier: GPL-2.0-only
"""One bounded ucode helper per tick. Six fresh, solicited procd reads.

No helper, descriptor or service data is kept between ticks. A helper cannot
perform its next query until the supervisor sends the next random request.
"""

import json
import os
import socket
import subprocess
import time


def _check(ok):
    if not ok:
        raise RuntimeError("incomplete service observation")


_QUERY = """
const ctx = require("ubus").connect(null, 1);
let out = {};
for (let name in ["openclash", "openclash-watchdog", "ax6-guard-resolver"]) {
    let rows = ctx.call("service", "list", { name: name })[name].instances;
    if (length(keys(rows)) != 1 || !rows[name])
        exit(2);
    let r = rows[name];
    let env = {};
    for (let k in ["AX6_CORE_TX", "AX6_WD_TX", "AX6_RESOLVER_TX", "AX6_GUARD_MODE"])
        if (exists(r.env, k))
            env[k] = r.env[k];
    out[name] = { pid: r.pid, incarnation: r.incarnation, running: r.running, env: env, watcher: name == "openclash-watchdog" ? r.command : null };
}
ctx.disconnect();
"""
SINGLE = _QUERY + 'print(sprintf("%J", out));\n'

# A fixed program. Neither the approval nor any configuration is executable.
MULTI = (
    """
const fs = require("fs");
for (let round = 0; round < 6; round++) {
    let key = fs.stdin.read(32);
    if (length(key) != 32)
        exit(1);
"""
    + _QUERY
    + """
    let payload = sprintf("%J", out);
    if (!length(payload) || length(payload) > 2048)
        exit(1);
    print(key + payload);
    if (!fs.stdout.flush())
        exit(1);
}
"""
)


class Batch:
    def __init__(self):
        self.proc = None
        self.sock = None
        self.count = 0
        self.active = False

    def __enter__(self):
        _check(self.sock is None and self.proc is None and self.count == 0 and not self.active)
        self.active = True
        return self

    def _start(self):
        self.sock, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with peer:
            self.proc = subprocess.Popen(
                ["/usr/bin/ucode", "-e", MULTI],
                stdin=peer,
                stdout=peer,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )

    def read(self):
        _check(self.active and self.count < 6)
        end = time.monotonic() + 0.35
        if self.count == 0:
            self._start()
        nonce = os.urandom(16).hex().encode()
        self.sock.settimeout(max(0, end - time.monotonic()))
        _check(self.sock.send(nonce) == len(nonce))
        self.sock.settimeout(max(0, end - time.monotonic()))
        packet, control, flags, _ = self.sock.recvmsg(2081)
        _check(not flags and not control and 32 < len(packet) <= 2080 and packet.startswith(nonce))
        self.count += 1
        if self.count == 6:
            _check(self.proc.wait(timeout=max(0, end - time.monotonic())) == 0)
            self.sock.settimeout(max(0, end - time.monotonic()))
            _check(self.sock.recv(1) == b"")
        obj = json.loads(packet[32:])
        _check(
            type(obj) is dict
            and set(obj) == {"openclash", "openclash-watchdog", "ax6-guard-resolver"}
            and time.monotonic() < end
        )
        return obj

    def __exit__(self, err, value, tb):
        self.active = False
        if self.sock is not None:
            self.sock.close()
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        if err is None:
            _check(self.count == 6 and self.proc.returncode == 0)
