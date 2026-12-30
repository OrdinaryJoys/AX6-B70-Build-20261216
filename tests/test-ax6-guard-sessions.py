#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline SOCK_DIAG contract. No socket creation, controller or target binary."""

import os
from pathlib import Path
import socket
import struct
import sys
from unittest.mock import patch

assert __debug__
root = Path(__file__).resolve().parents[1] / "tools/guard-net"
sys.path[:0] = [str(root), str(root / "procd")]
import observe as o
from retire import sessions as m


def test_frames():
    """Deterministic SOCK_DIAG framing, state and queue regressions. No live sockets."""
    rejects = 0
    passes = 0

    def frame(kind, body, flags=2, seq=37, pid=1442):
        return m.HEADER.pack(len(body) + 16, kind, flags, seq, pid) + body

    done = frame(3, bytes(4))
    for family in (socket.AF_INET, socket.AF_INET6):

        def body(state=10, port=7890, uid=51951, inode=18, queue=0, unacked=0, peer=3200, local=False):
            b = bytearray(72)
            struct.pack_into("=BB", b, 0, family, state)
            struct.pack_into("!HH", b, 4, port, peer)
            struct.pack_into("=IIII", b, 56, queue, unacked, uid, inode)
            host = (
                ("127.0.0.1" if family == socket.AF_INET else "::1")
                if local
                else ("192.0.2.130" if family == socket.AF_INET else "2001:db8:8::2")
            )
            for i in (8, 24):
                addr = socket.inet_pton(family, host)
                b[i : i + len(addr)] = addr
            return bytes(b)

        base = frame(20, body())

        def deny(messages, source=(0, 0), flags=0):
            nonlocal rejects
            try:
                m.packet(messages, source, flags, 37, 1442, family, set())
            except RuntimeError:
                rejects += 1
                return
            raise AssertionError("unexpected acceptance")

        def accept(**kw):
            nonlocal passes
            seen = set()
            assert (
                m.packet(base + frame(20, body(**kw)) + done, (0, 0), 0, 37, 1442, family, seen) is True
            )
            assert seen == {7890}
            passes += 1

        for i in range(1, len(base)):
            deny(base[:i])
        for packet in (
            b"",
            base + done + b"x",
            done + base,
            base + frame(3, b""),
            frame(20, b""),
            frame(2, b"err"),
            frame(20, body(), seq=1),
            frame(20, body(), pid=1),
            frame(20, body(), flags=18),
            frame(20, body(), flags=0),
            frame(3, bytes([1, 0, 0, 0])),
            frame(20, bytes([0]) + body()[1:]),
        ):
            deny(packet)
        deny(base, (1442, 0))
        deny(base, flags=32)
        deny(base, (0, 1))
        for k in (7890, 7892):
            for x in (
                dict(uid=0),
                dict(queue=1),
                dict(uid=1),
                dict(state=1, local=True),
                dict(state=1),
                dict(state=2),
                dict(state=3, uid=0, inode=0),
                dict(state=4, unacked=1),
                dict(state=4, inode=0, uid=0, unacked=2),
                dict(state=4, inode=0, uid=0, unacked=1, queue=1),
                dict(state=5, inode=0, uid=0, unacked=1),
                dict(state=1, inode=0, uid=0),
                dict(state=4, inode=1, uid=0, unacked=1),
            ):
                deny(frame(20, body(port=k, **x)))
            # An empty TCP_INFO record cannot classify the remaining byte.
            deny(frame(20, body(state=4, port=k, inode=0, uid=0, unacked=1)))
            accept(state=5, port=k, inode=0, uid=0, unacked=0)
            accept(state=6, port=k, inode=0, uid=0, unacked=0)
        deny(frame(20, body(port=32561, peer=443, state=1)))
        deny(frame(20, body(port=32561, peer=443, state=4, inode=0, uid=0, unacked=2)))
        accept(port=12500, state=1, local=True)
        accept(port=59877, state=1, peer=443, uid=123)

        def fin(
            inbound, *, unacked=0, acked=None, sent=523, unsent=1, retrans=0, state=4, size=248, kind=2
        ):
            value = bytearray(size)
            value[0] = state
            if acked is None:
                acked = sent + int(not inbound)
            struct.pack_into("=I", value, 24, unacked)
            struct.pack_into("=Q", value, 120, acked)
            struct.pack_into("=I", value, 144, unsent)
            struct.pack_into("=QQ", value, 200, sent, retrans)
            return struct.pack("=HH", size + 4, kind) + value

        for uid in (0, 51951):
            for k, peer in ((7890, 52422), (7892, 52422), (59199, 443)):
                inbound = k in m.PORTS
                row = dict(port=k, peer=peer, inode=0, uid=uid, state=4, unacked=1)
                q = body(**row)
                stats = fin(inbound)
                accept(**dict(row, state=5, unacked=0))
                for size in (216, 248, 280):
                    good = (
                        q
                        + struct.pack("=HHI", 8, 8, 0)
                        + fin(inbound, size=size)
                        + struct.pack("=HH", 4, 6)
                    )
                    assert m.inspect(good, family) is None
                    assert m.packet(base + frame(20, good) + done, (0, 0), 0, 37, 1442, family, set())
                    passes += 1
                # Already sent or queued application bytes, one-byte ambiguity,
                # mismatched state, noncanonical or duplicate attributes, live FD.
                for options in [
                    dict(unacked=1),
                    dict(acked=521),
                    dict(sent=524, acked=522),
                    dict(unsent=0),
                    dict(unsent=2),
                    dict(retrans=1),
                    dict(state=5),
                    dict(acked=524 if inbound else 523),
                    dict(kind=0x8002),
                    dict(kind=0x4002),
                    dict(kind=4),
                ]:
                    deny(frame(20, q + fin(inbound, **options)))
                for attr in (
                    b"",
                    stats * 2,
                    stats[:216],
                    stats + b"xx",
                    bytes(4),
                    struct.pack("=HH", 8, 2) + bytes(4),
                ):
                    deny(frame(20, q + attr))
                for j in range(4, 220, 4):
                    deny(frame(20, q + struct.pack("=HH", j, 2) + stats[4:j]))
                for bad in (
                    dict(inode=1234),
                    dict(queue=1),
                    dict(unacked=2),
                    dict(unacked=0),
                    dict(state=5),
                ):
                    if not inbound and uid == 0 and bad == dict(inode=1234):
                        # An unrelated live UID 0 HTTPS connection is neither
                        # a proxy listener nor an unidentified orphan.
                        assert m.inspect(body(**dict(row, **bad)) + stats, family) is None
                        passes += 1
                    else:
                        deny(frame(20, body(**dict(row, **bad)) + stats))

    print("DIAG_REGRESSIONS", rejects, "expected refusals", passes, "allowed rows IPv4/IPv6")


def test_owners():
    """Test filtered listener data and full-census separation with fake datagrams."""
    s = m
    items = problem = queries = seqs = None
    a, b = o._V4, o._V6
    t, u = o._TCP, o._UDP

    def msg(af, proto, port, owner, inode, addr):
        body = bytearray(72)
        struct.pack_into("=BB", body, 0, af, 10 if proto == t else 7)
        struct.pack_into("!H", body, 4, port)
        struct.pack_into("=II", body, 64, owner, inode)
        body[8:24] = addr
        return (af, proto, bytes(body))

    def replace(row, off, data):
        af, p, body = row
        return af, p, body[:off] + data + body[off + len(data) :]

    base = [
        msg(af, p, 1053, 51952, 21 + i, o._LOOP[af])
        for i, (af, p) in enumerate(((a, t), (a, u), (b, t), (b, u)))
    ]
    base.extend([msg(a, p, 7874, 51951, 11 + i, o._LOOP[a]) for i, p in enumerate((t, u))])
    base.append(msg(b, t, 7890, 51951, 13, bytes(16)))

    class Diag:
        def __init__(self, *args):
            assert args == (socket.AF_NETLINK, socket.SOCK_RAW, s.NETLINK_SOCK_DIAG)
            self.q = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def bind(self, p):
            assert p == (0, 0)

        def settimeout(self, f):
            assert f > 0

        def getsockname(self):
            return 21141, 0

        def sendto(self, data, dst):
            n, k, mask, self.seq, pid = s.HEADER.unpack_from(data)
            assert (n, k, mask, pid, dst) == (len(data), 20, 0x301, 21141, (0, 0))
            assert self.seq and self.seq not in seqs
            seqs.append(self.seq)
            af, p, states = struct.unpack_from("=BB2xI", data, 16)
            self.q = (af, p)
            assert data[24:] == bytes(48)
            queries.append((af, p, states))
            return len(data)

        def recvmsg(self, n):
            def frame(k, body):
                return s.HEADER.pack(16 + len(body), k, 2, self.seq, 21141) + body

            assert self.q
            out = b"".join(frame(20, x) for a, p, x in items if self.q == (a, p))
            self.q = None
            if problem != "incomplete":
                out += frame(3, bytes(4))
            if problem == "incomplete":
                raise TimeoutError()
            return out, [], 32 if problem == "truncated" else 0, (0, 0)

    def files(pid):
        return ["11", "12", "13", "14", "15"] if pid == 91 else ["21", "22", "23", "24"]

    def read(name, dir_fd):
        return b"socket:[" + (b"0" if problem == "missing" else name) + b"]"

    tests = 0

    def check(records, valid=False, problem_kind=None):
        nonlocal items, problem, queries, seqs, tests
        items = records
        problem = problem_kind
        queries, seqs = [], []
        with (
            patch.object(socket, "AF_NETLINK", 16, create=True),
            patch.object(socket, "socket", Diag),
            patch.object(os, "open", lambda p, flags: int(p.split("/")[2])),
            patch.object(os, "close", lambda _: None),
            patch.object(os, "readlink", read),
            patch.object(os, "listdir", files),
        ):
            try:
                ok = o.listeners(91, 92, "proxy", 1053)
            except o.JointHold:
                ok = False
            assert ok is valid
            if valid:
                assert len(queries) == 4 and set(queries) == {
                    (af, p, 1 << (10 if p == t else 7)) for af in (a, b) for p in (t, u)
                }
                queries, seqs = [], []
                assert s.idle("proxy")
                assert queries == [(a, t, 0xFFFFFFFF), (b, t, 0xFFFFFFFF)]
        tests += 1

    check(base, True)
    check(base + [msg(a, t, 7890, 51951, 14, bytes(16))], True)
    check(base + [msg(a, t, 8860, 7, 900, bytes(16))], True)
    for e in ("missing", "incomplete", "truncated"):
        check(base, False, e)
    for i, item in enumerate(base):
        rest = base[:i] + base[i + 1 :]
        check(rest)
        check(base + [item])
        for off, data in (
            (0, b"\x03"),
            (1, b"\x01"),
            (6, b"\x00\x02"),
            (8, b"\x7b"),
            (64, bytes(4)),
            (68, bytes(4)),
            (68, struct.pack("=I", 99)),
        ):
            check(rest + [replace(item, off, data)])
    check(base + [msg(b, t, 7874, 51951, 14, o._LOOP[b])])
    check(base + [msg(b, u, 7874, 51951, 14, o._LOOP[b])])
    check(base + [msg(a, t, 7890, 51951, 13, bytes(16))])
    print("FILTERED_DIAG", tests - 3, "rejected 3 accepted; full authorization census requests verified")


def test_cookies():
    """Two-pass SOCK_DIAG matching and bounds against synthetic kernel replies."""
    visits = fixtures = None
    v4, v6 = socket.AF_INET, socket.AF_INET6
    cases = refused = 0

    def row(af, mode, cid, detail=False):
        b = bytearray(72)
        b[0] = af
        port, peer = mode
        b[1] = 4 if cid else 10
        struct.pack_into("!HH", b, 4, port, peer)
        struct.pack_into("=Q", b, 44, cid or 123456)
        struct.pack_into("=IIII", b, 56, 0, int(bool(cid)), 51951, 0 if cid else 5887)
        if detail:
            info = bytearray(280)
            info[0] = 4
            struct.pack_into("=Q", info, 120, 13 + int(port not in m.PORTS))
            struct.pack_into("=I", info, 144, 1)
            struct.pack_into("=Q", info, 200, 13)
            b += struct.pack("=HH", 284, 2) + info
        return bytes(b)

    class Channel:
        def __init__(self, *args):
            assert args == (socket.AF_NETLINK, socket.SOCK_RAW, 4)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def bind(self, a):
            assert a == (0, 0)

        def getsockname(self):
            return (10442, 0)

        def settimeout(self, t):
            assert 0 < t <= 0.45

        def sendto(self, p, a):
            n, k, mask, self.seq, pid = m.HEADER.unpack_from(p)
            assert (n, k, mask, pid, a) == (len(p), 20, 0x301, 10442, (0, 0))
            self.af, proto, self.ext, states = struct.unpack_from("=BBBxI", p, 16)
            assert self.af in (v4, v6) and proto == 6 and p[19] == 0
            assert (self.ext, states) in ((0, 0xFFFFFFFF), (2, 16))
            visits.append((self.af, self.ext))
            return len(p)

        def recvmsg(self, n):
            def frame(kind, value):
                return m.HEADER.pack(16 + len(value), kind, 2, self.seq, 10442) + value

            chunk = b"".join(frame(20, x) for x in fixtures[self.ext][self.af])
            return chunk + frame(3, bytes(4)), [], 0, (0, 0)

    def run(first, detail, allow=False, budget=m.MAX_BYTES, af=v4, clock=False, other=False):
        nonlocal visits, fixtures, cases, refused
        visits = []
        fixtures = {n: {v4: [], v6: []} for n in (0, 2)}
        fixtures[0][v4].append(row(v4, (7890, 0), 0))
        fixtures[0][af].extend(first)
        fixtures[2][af].extend(detail)
        if other:
            second = v6 if af == v4 else v4
            fixtures[0][second].append(row(second, (7890, 63000), 23))
            fixtures[2][second].append(row(second, (7890, 63000), 23, True))
        ticks = [0.0]

        def now():
            if clock and (af, 2) in visits:
                ticks[0] = 0.46
            return ticks[0]

        cases += 1
        with (
            patch.object(m.socket, "AF_NETLINK", 16, create=True),
            patch.object(m.socket, "socket", Channel),
            patch.object(m, "MAX_BYTES", budget),
            patch.object(m.time, "monotonic", now),
        ):
            try:
                assert m.idle("proxy")
            except RuntimeError:
                assert not allow
                refused += 1
            else:
                assert allow, visits
                assert visits == [(v4, 0), (v6, 0)] + (
                    [(v4, 2), (v6, 2)] if other else [(af, 2)] if first else []
                )

    run([], [], True)
    for a in (v4, v6):
        for p in ((7890, 36144), (7892, 44320), (34228, 443)):
            x = row(a, p, 9)
            y = row(a, p, 9, True)
            run([x], [y], True, af=a)
            run([x], [y], True, af=a, other=True)
            for z in ([], [x], [y, y], [row(a, p, 11, True)], [y[:-4]]):
                run([x], z, af=a)
            for z in (x[:44] + bytes(8) + x[52:], x[:44] + b"\xff" * 8 + x[52:]):
                run([z], [y], af=a)
            run([x, x], [y], af=a)
            run([x], [y], budget=607, af=a)
            run([x], [y], clock=True, af=a)
            for offset in (0, 1, *range(4, 52), *range(56, 72), 76, 100, 196, 220, 276, 284):
                z = bytearray(y)
                z[offset] ^= 1
                run([x], [bytes(z)], af=a)
            # Cap the *number* of candidates independently of the byte cap.
            run(
                [row(a, p, j) for j in range(1, 1026)],
                [row(a, p, j, True) for j in range(1, 1026)],
                af=a,
            )
            assert visits[-1] == (a, 0)
    print(
        "TARGETED_DIAG",
        refused,
        "rejected",
        cases - refused,
        "allowed, two families, common time and byte limits",
    )


if __name__ == "__main__":
    test_frames()
    test_owners()
    test_cookies()
