#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only parser fixtures. This suite never opens a host network socket."""

from pathlib import Path
import struct
import socket
import sys
import time
from unittest.mock import patch

assert __debug__
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/guard-net"))
from retire import tap

seen = 0


def denied(fn, *a):
    global seen
    try:
        fn(*a)
    except (OSError, RuntimeError, ValueError, KeyError, struct.error):
        seen += 1
        return
    raise AssertionError((fn.__name__, a[:1]))


def attr(k, v):
    return struct.pack("=HH", 4 + len(v), k) + v + bytes((-len(v)) % 4)


index = 25
device = "ztisolated"
name = device.encode() + b"\0"
v4 = socket.AF_INET
v6 = socket.AF_INET6
row = {"v4": ["192.0.2.70"], "v6": ["2001:db8::70"]}


def link(
    index=index, name=name, tun=b"tun\0", kind=b"\x02", status=0x10001, hardware=1
):
    data = attr(1, tun) + attr(2, attr(3, kind))
    return (
        struct.pack("=BBHiII", 0, 0, hardware, index, status, 0)
        + attr(3, name)
        + attr(18, data)
    )


def address(af, flags=128, index=index, local=None, scope=0, extra=b"", life=(8, 9)):
    ip = socket.inet_pton(af, row["v4" if af == v4 else "v6"][0])
    head = struct.pack("=BBBBI", af, 8 * len(ip), flags & 255, scope, index)
    return (
        head
        + attr(1, ip)
        + attr(2, ip if local is None else local)
        + attr(6, struct.pack("=IIII", *life, 0, 0))
        + attr(8, struct.pack("=I", flags))
        + extra
    )


def parser():
    ref = link()
    assert tap._link(ref, index, name) is None
    for i in range(len(ref)):
        denied(tap._link, ref[:i], index, name)
    for x in [
        link(index=0),
        link(name=b"ztother\0"),
        link(tun=b"fake\0"),
        link(kind=b"\x01"),
        link(status=1),
        link(status=0x10000),
        link(status=0x10011),
        link(hardware=2),
        ref + attr(3, name),
        ref + b"\0",
        ref + bytes(4),
    ]:
        denied(tap._link, x, index, name)
    for family in (v4, v6):
        expected = address(family)
        assert (
            tap._address(expected, index, family)
            == row["v4" if family == v4 else "v6"][0]
        )
        for j in range(len(expected)):
            denied(tap._address, expected[:j], index, family)
        for flags in (4, 8, 32, 64, 128 + 4, 128 + 8, 128 + 32, 128 + 64, 4096):
            denied(tap._address, address(family, flags), index, family)
        for kw in (
            dict(index=24),
            dict(scope=253),
            dict(scope=254),
            dict(local=b"x"),
            dict(extra=attr(1, b"x")),
            dict(extra=attr(8, bytes(4))),
            dict(life=(0, 0)),
            dict(life=(7, 2)),
        ):
            denied(tap._address, address(family, **kw), index, family)
        denied(tap._address, expected, index, v4 if family == v6 else v6)


def frame(kind, flags, seq, port, body):
    return struct.pack("=IHHII", 16 + len(body), kind, flags, seq, port) + body


class Reply:
    def __init__(self, at=0, change=""):
        self.at, self.change = at, change
        self.count = 0
        self.pending = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, t):
        assert t > 0

    def setsockopt(self, *opt):
        assert opt == (270, 12, 1)

    def bind(self, who):
        assert who == (0, 0)

    def getsockname(self):
        return 501, 0

    def sendto(self, data, peer):
        assert not self.pending and peer == (0, 0)
        self.count += 1
        length, cmd, flags, seq, port = struct.unpack_from("=IHHII", data)
        assert (
            length == len(data)
            and port == 501
            and seq
            and flags == (1 if cmd == 18 else 0x301)
        )
        what = self.change if self.at == self.count else ""
        if what == "short":
            return 0
        port += int(what == "port")
        seq += int(what == "seq")
        if cmd == 18:
            data2 = link(status=1 if what == "drift" else 0x10001)
            entry = frame(16, 0, seq, port, data2)
            if what == "extra":
                entry += entry
        else:
            assert cmd == 22 and struct.unpack_from("=I", data, 20)[0] == index
            af = data[16]
            content = address(
                af,
                flags=32 if what == "drift" else 128,
                life=(7, 8) if what == "lifetime" else (8, 9),
            )
            entry = frame(
                20,
                {"interrupted": 50, "unfiltered": 2}.get(what, 34),
                seq,
                port,
                content,
            )
            if what == "extra":
                entry += entry
            done = frame(
                3,
                50 if what == "final" else 34,
                seq,
                port,
                struct.pack("=i", -4 if what == "error" else 0),
            )
            if what == "trailing":
                done += bytes(4)
            if what == "missing":
                done = b""
            if what == "split":
                self.pending.append(done)
            else:
                entry += done
        if what == "truncated":
            entry = entry[:-1]
        if what == "length":
            entry = bytes(4) + entry[4:]
        if what == "unexpected":
            entry = frame(2, 0, seq, port, bytes(4))
        self.pending.insert(0, entry)
        return len(data)

    def recvmsg(self, limit):
        if not self.pending:
            raise TimeoutError
        body = self.pending.pop(0)
        assert len(body) <= limit
        mod = self.change if self.count == self.at else ""
        return (
            body,
            [1] if mod == "ancillary" else [],
            int(mod == "flag"),
            (int(mod == "peer"), 0),
        )


def transaction(pos, kind):
    fake = Reply(pos, kind)
    with (
        patch.object(socket, "AF_NETLINK", 16, create=True),
        patch.object(socket, "socket", return_value=fake),
        patch.object(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC, create=True),
    ):
        try:
            tap.live(index, device, row)
        finally:
            assert fake.closed
    assert fake.count == 6


if __name__ == "__main__":
    parser()
    transaction(0, "")
    for pos in range(1, 7):
        for obj in (
            "short",
            "port",
            "seq",
            "drift",
            "extra",
            "truncated",
            "length",
            "unexpected",
            "ancillary",
            "flag",
            "peer",
        ):
            denied(transaction, pos, obj)
        if pos in (1, 6):
            continue
        for obj in (
            "interrupted",
            "unfiltered",
            "final",
            "error",
            "trailing",
            "missing",
        ):
            denied(transaction, pos, obj)
        transaction(pos, "split")
        transaction(pos, "lifetime")
    assert seen >= 300
    print("TAP_STRICT", seen, "expected refusals 9 successful transactions")
