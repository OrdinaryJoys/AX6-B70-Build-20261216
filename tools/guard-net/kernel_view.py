# SPDX-License-Identifier: GPL-2.0-only
"""Read-only transcript of the Linux nftables API. No mutating message types.

Mirror the installed CLI's full, validated view *only* on an owned, active
lease. This is not a policy parser or a new source of authorization. Every
sample still reads all objects and all elements and brackets them with fresh
namespace / generation observations. Any disagreement disables this optional
path and requires the existing JSON checks in the same observation.
"""

import os, socket, struct, time
from generation import query

try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256

NL = struct.Struct("=IHHII")
NF = struct.Struct("!BBH")
ATTR = struct.Struct("=HH")
# Linux uapi/linux/netfilter/nf_tables.h, enum nf_tables_msg_types.
# GET* only. In particular never GETOBJ_RESET, GETRULE_RESET or GETSETELEM_RESET.
GETS = (1, 4, 7, 10, 13, 19, 23)
TABLE, CHAIN, RULE, SET, ELEMENT, OBJECT, FLOWTABLE = GETS
NFTABLES = 10 << 8
DUMP_REQUEST = 0x301
MULTI = 0x002
MULTI_APPEND = 0x802


def require(ok):
    if not ok:
        raise ValueError("unexpected nftables transcript")


def attrs(raw, start=0):
    pos = start
    while pos < len(raw):
        size, key = ATTR.unpack_from(raw, pos)
        end = pos + size
        require(4 <= size and end <= len(raw))
        yield key & 0x3FFF, raw[pos + 4 : end]
        pos = (end + 3) & ~3
    require(pos == len(raw))


def fields(raw):
    d = {}
    for k, v in attrs(raw):
        if k in d:
            require(not v and not d[k])
        d[k] = v
    return d


def nla(k, v):
    return ATTR.pack(len(v) + 4, k) + v + b"\0" * (-len(v) % 4)


def nbo(x):
    return int.from_bytes(x, "big")


class Reader:
    def __init__(self, sock, cut):
        self.s = sock
        self.end = cut
        self.seq = 1 + int.from_bytes(os.urandom(3), "big")
        sock.bind((0, 0))
        self.port = sock.getsockname()[0]
        self.key = query()
        self.bytes = 0

    def fetch(self, key, family=0, payload=b""):
        require(key in GETS and type(key) is int)
        require(
            (key == ELEMENT and family in (1, 2, 3, 5, 7, 10) and payload)
            or (key != ELEMENT and not family and not payload)
        )
        self.seq += 1
        s = self.s
        msg = (
            NL.pack(20 + len(payload), NFTABLES + key, DUMP_REQUEST, self.seq, self.port)
            + NF.pack(family, 0, 0)
            + payload
        )
        require(s.sendto(msg, (0, 0)) == len(msg))
        while True:
            require(time.monotonic() < self.end)
            raw, oob, flags, source = s.recvmsg(65536)
            self.bytes += len(raw)
            require(
                not oob
                and not flags
                and source == (0, 0)
                and 0 < len(raw) <= 65536
                and self.bytes <= 12 * 1024 * 1024
            )
            pos = 0
            while pos < len(raw):
                size, kind, bits, seq, port = NL.unpack_from(raw, pos)
                end = pos + size
                require(20 <= size and end <= len(raw) and (seq, port) == (self.seq, self.port))
                if kind == 3:
                    require(bits == MULTI and end == len(raw) and raw[pos + 16 : end] == b"\0" * 4)
                    return
                require(
                    kind == NFTABLES + key - 1
                    and bits == (MULTI_APPEND if key in (RULE, OBJECT, FLOWTABLE) else MULTI)
                )
                af, v, gen = NF.unpack_from(raw, pos + 16)
                require(
                    not v
                    and gen == self.key[2] & 65535
                    and af in (1, 2, 3, 5, 7, 10)
                    and (not family or af == family)
                )
                yield af, raw[pos + 20 : end]
                pos = (end + 3) & ~3
            require(pos == len(raw))


def counters(blob):
    # Only named counter objects, plain base-chain counters and anonymous
    # counter expressions have these two mutable u64 fields. Never mask IDs.
    d = fields(blob)
    require({1, 2} <= d.keys() <= {1, 2, 3} and len(d[1]) == len(d[2]) == 8 and not d.get(3))
    return mapped(mapped(blob, 1, lambda _: bytes(8)), 2, lambda _: bytes(8))


def mapped(blob, key, fn):
    out = bytearray(blob)
    pos = 0
    hits = 0
    for tag, v in attrs(blob):
        if tag == key:
            hits += 1
            new = fn(v)
            require(len(new) == len(v))
            out[pos + 4 : pos + 4 + len(v)] = new
        pos += (len(v) + 7) & ~3
    require(hits)
    return bytes(out)


def spans(buf):
    pos = 0
    while pos < len(buf):
        length, tag = ATTR.unpack_from(buf, pos)
        end = pos + length
        require(length >= 4 and end <= len(buf))
        yield tag & 0x3FFF, pos + 4, end
        pos = (end + 3) & ~3
    require(pos == len(buf))


def locations(raw):
    # Identify only u64 packet and byte data in anonymous counters. Preserve
    # all NLA framing, names, flags, padding, IDs and the entire rule order.
    for tag, a, b in spans(raw):
        if tag != 4:
            continue
        for item, c, d in spans(raw[a:b]):
            require(item == 1)
            block = raw[a + c : a + d]
            if b"counter\0" not in block:
                continue
            fields_ = fields(block)
            if fields_.get(1) != b"counter\0":
                continue
            require(fields_.keys() == {1, 2})
            (x,) = [i for k, i, j in spans(block) if k == 2]
            seen = set()
            for key, u, w in spans(fields_[2]):
                if key == 3:
                    require(u == w)
                    continue
                require(key in (1, 2) and key not in seen and w - u == 8)
                seen.add(key)
                yield a + c + x + u
            require(seen == {1, 2})


def blank(raw, positions):
    out = bytearray(raw)
    for pos in positions:
        require(pos + 8 <= len(raw))
        out[pos : pos + 8] = bytes(8)
    return out


class Slots:
    """A compact, single-observation cursor into an immutable byte layout.

    A match still requires the complete framed transcript. An offset cannot
    apply to a different expression without changing the surrounding bytes,
    length or order and therefore the digest. Never skip an entire counter.
    """

    def __init__(self, known=None):
        self.build = bytearray() if known is None else None
        self.known = None if known is None else memoryview(known).cast("I")
        self.rule = 0
        self.cursor = 0

    def normalize(self, raw):
        self.rule += 1
        require(self.rule < 65536)
        if self.known is None:
            if b"counter\0" not in raw:
                return raw
            positions = tuple(locations(raw))
            require(len(self.build) + 4 * len(positions) <= 65536)
            for pos in positions:
                self.build.extend(struct.pack("=I", (self.rule << 16) | pos))
            return blank(raw, positions) if positions else raw
        start = self.cursor
        while self.cursor < len(self.known) and self.known[self.cursor] >> 16 == self.rule:
            self.cursor += 1
        if start == self.cursor:
            return raw
        return blank(raw, (v & 65535 for v in self.known[start : self.cursor]))

    def finish(self):
        require(self.known is None or self.cursor == len(self.known))


def normalize(kind, raw):
    # Exclude non-counter objects, offloaded and device-bound chains, owned
    # or dormant tables, and flow tables. Fall back to the original reader.
    if kind == RULE:
        return blank(raw, tuple(locations(raw))) if b"counter\0" in raw else raw
    elif kind == OBJECT:
        require(fields(raw)[3] == b"\0\0\0\1")
        return mapped(raw, 4, counters)
    elif kind == CHAIN:
        head = fields(raw)
        require(nbo(head.get(10, b"")) in (0, 1))
        if 4 in head:
            require(set(fields(head[4])) <= {1, 2})
        if 8 in head:
            return mapped(raw, 8, counters)
    elif kind == TABLE:
        table = fields(raw)
        require(7 not in table and not nbo(table.get(2, b"")))
    elif kind == FLOWTABLE:
        raise ValueError("flowtable")
    return raw


def timer(raw, table, name):
    obj = fields(raw)
    require(set(obj) == {1, 2, 3} and obj[1] == table and obj[2] == name)
    keys = []
    for tag, value in attrs(obj[3]):
        entry = fields(value)
        require(
            tag == 1 and set(entry) == {1, 5} and len(entry[5]) == 8 and 1000 <= nbo(entry[5]) <= 3000
        )
        key = fields(entry[1])
        require(set(key) == {1})
        keys.append(key[1])
    if not keys:
        return False
    require(sorted(keys) == [b"\x06", b"\x11"])
    return True


def signature(rd, slots=None):
    if slots is None:
        slots = Slots()
    # Hash order and framing, including unnamed sets and nested expressions.
    # The only exceptions are live accounting values and two exact timer sets.
    h = sha256()
    fmt = struct.Struct("!BBI").pack
    sets = []
    seen = set()
    timers = set()
    for key in (TABLE, CHAIN, RULE, SET, OBJECT, FLOWTABLE):
        for af, raw in rd.fetch(key):
            value = slots.normalize(raw) if key == RULE else normalize(key, raw)
            h.update(fmt(key, af, len(value)))
            h.update(value)
            if key == SET:
                d = fields(raw)
                table, name = d[1], d[2]
                flags = nbo(d.get(3, b""))
                require(
                    (af, table, name) not in seen
                    and len(sets) < 512
                    and all(
                        len(n) <= 256 and n[-1:] == b"\0" and b"\0" not in n[:-1]
                        for n in (table, name)
                    )
                )
                seen.add((af, table, name))
                live = (
                    af == 1
                    and table in (b"ax6_service_lease\0", b"ax6_uid_guard\0")
                    and name == b"alive\0"
                )
                if live:
                    require(flags == 16 and nbo(d[5]) == 1 and nbo(d[11]) == 3000)
                    timers.add(table)
                else:
                    # fw4 may use an anonymous, *constant* verdict map (vmap).
                    plain = not flags & ~0x87
                    vmap = flags in (11, 15) and d.get(6) == b"\xff\xff\xff\0"
                    require((plain or vmap) and not (set(d) & {11, 12, 17, 18}))
                sets.append((af, table, name, live))
    require(len(timers) == 2)
    for af, table, name, live in sets:
        q = nla(1, table) + nla(2, name)
        h.update(fmt(ELEMENT, af, len(q)))
        h.update(q)
        count = 0
        for family, row in rd.fetch(ELEMENT, af, q):
            if live:
                require(count <= 1 and timer(row, table, name) == (count == 0))
            else:
                require(family == af)
                h.update(fmt(ELEMENT - 1, af, len(row)))
                h.update(row)
            count += 1
        if live:
            require(count in (1, 2))
    slots.finish()
    return h.digest()


def capture(slots=None):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.settimeout(0.075)
        reader = Reader(sock, time.monotonic() + 0.24)
        digest = signature(reader, slots)
        require(reader.key == query())
        return digest


class Mirror:
    """No live payload cache. Original CLI readback still runs periodically."""

    def __init__(self):
        self.retired = False
        self.reference = None
        self.counter = 0

    def bind(self, expected):
        if self.reference is None and not self.retired:
            try:
                plan = Slots()
                sig = capture(plan)
                self.reference = expected, sig, bytes(plan.build)
            except (ValueError, KeyError, IndexError, RuntimeError, OSError, struct.error):
                self.retired = True

    def verify(self):
        if self.retired or self.reference is None:
            return None
        self.counter += 1
        # A normal tick has a pre- and a post-publication observation. Recheck
        # using the primary reader at least once every sixteen observations.
        if self.counter % 16 == 0:
            return None
        expected, signature, marks = self.reference
        try:
            if capture(Slots(marks)) == signature:
                return expected
        except (ValueError, KeyError, IndexError, RuntimeError, OSError, struct.error):
            pass
        self.retired = True
        return None
