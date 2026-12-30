# SPDX-License-Identifier: GPL-2.0-only
"""Fresh read-only route snapshots for a *previously enrolled* ZeroTier TAP.

No subscriptions, cached socket, saved verdict, or writes. Use the strict
ifindex dump API in the pinned kernel. Errors invalidate the current lease.
"""

import os
import socket
import struct
import time

_NL = struct.Struct("=IHHII")
_IF = struct.Struct("=BBHiII")
_ADDR = struct.Struct("=BBBBI")
_ATTR = struct.Struct("=HH")
_FLAGS = struct.Struct("=I")
_FILTERED = 2 | 32  # NLM_F_MULTI | NLM_F_DUMP_FILTERED
_UNREADY = 4 | 8 | 32 | 64  # optimistic, DAD failed, deprecated or tentative
_UP = 1 | 0x10000  # IFF_UP | IFF_LOWER_UP
_INET, _INET6 = socket.AF_INET, socket.AF_INET6


def _check(value):
    if not value:
        raise RuntimeError("inconsistent TAP observation")


def _attrs(raw, pos, fields):
    out = {}
    while pos < len(raw):
        size, key = _ATTR.unpack_from(raw, pos)
        kind = key & 0x3FFF
        end = pos + size
        _check(size >= 4 and end <= len(raw))
        if kind in fields:
            _check(
                kind not in out
                and (key == kind or key == kind | 0x8000 and fields[kind])
            )
            out[kind] = raw[pos + 4 : end]
        pos += (size + 3) & ~3
    _check(pos == len(raw))
    return out


def _link(data, index, name):
    family, pad, kind, identity, flags, change = _IF.unpack_from(data)
    _check(
        not (family or pad or change)
        and kind == 1
        and identity == index
        and flags & _UP == _UP
        and not flags & 0x18
    )
    base = _attrs(data, 16, {3: False, 18: True})
    info = _attrs(base[18], 0, {1: False, 2: True})
    tun = _attrs(info[2], 0, {3: False})
    _check(base[3] == name and info[1] == b"tun\0" and tun[3] == b"\x02")


_ADDRESS_FIELDS = {1: False, 2: False, 6: False, 8: False}


def _address(data, index, family):
    af, prefix, low, scope, identity = _ADDR.unpack_from(data)
    length = 4 if family == _INET else 16
    _check(af == family and identity == index and 0 <= prefix <= length * 8)
    v = _attrs(data, 8, _ADDRESS_FIELDS)
    (flags,) = _FLAGS.unpack(v[8])
    _check(low == flags & 255 and not flags & ~0xFFF)
    ip = v[1]  # IFA_ADDRESS
    _check(len(ip) == length and v.get(2, ip) == ip)
    if family == _INET6 and scope == 253:
        _check(ip[0] == 0xFE and ip[1] & 0xC0 == 0x80)
        return None
    # IFA_LOCAL is mandatory for IPv4. Reject a point-to-point peer
    # masquerading as a local address on either family.
    preferred, valid, _, _ = struct.unpack("=IIII", v[6])
    _check(
        not scope
        and not flags & _UNREADY
        and 0 < preferred <= valid
        and (family == _INET6 or 2 in v)
    )
    return socket.inet_ntop(af, ip)


def _reply(s, cmd, seq, port, body, deadline):
    dump = cmd == 22  # RTM_GETADDR; otherwise RTM_GETLINK
    packet = _NL.pack(16 + len(body), cmd, 0x301 if dump else 1, seq, port) + body
    _check(s.sendto(packet, (0, 0)) == len(packet))
    budget = 131072
    while True:
        left = deadline - time.clock_gettime(time.CLOCK_BOOTTIME)
        _check(left > 0 and budget > 0)
        s.settimeout(left)
        data, anc, truncated, peer = s.recvmsg(min(budget, 65536))
        budget -= len(data)
        _check(data and not anc and not truncated and peer == (0, 0))
        pos = 0
        while pos < len(data):
            length, kind, flags, serial, dest = _NL.unpack_from(data, pos)
            end = pos + length
            _check(16 <= length and end <= len(data) and serial == seq and dest == port)
            payload = data[pos + 16 : end]
            pos += (length + 3) & ~3
            _check(pos <= len(data))
            if not dump:
                _check(kind == 16 and flags == 0 and pos == len(data))
                yield payload
                return
            # A successful multipart response has neither NLM_F_DUMP_INTR
            # nor an omitted filter, and ends at a zero-status NLMSG_DONE.
            _check(flags == _FILTERED)
            if kind == 3:
                _check(pos == len(data) and payload == bytes(4))
                return
            _check(kind == 20)
            yield payload


def live(index, device, row):
    from retire.zt_dynamic import _device

    _device(device)
    _check(type(index) is int and 0 < index < 2**31)
    name = device.encode("ascii") + b"\0"
    expected = (sorted(row["v4"]), sorted(row["v6"]))
    _check(
        all(
            0 < len(group) <= 256 and len(set(group)) == len(group)
            for group in expected
        )
    )
    (first,) = _FLAGS.unpack(os.urandom(4))
    first = 1 + (first & 0x7FFFFFFF)
    end = time.clock_gettime(time.CLOCK_BOOTTIME) + 0.18
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        s.settimeout(0.18)
        s.setsockopt(270, 12, 1)  # SOL_NETLINK, NETLINK_GET_STRICT_CHK
        s.bind((0, 0))
        port, groups = s.getsockname()
        _check(port > 0 and not groups)
        link = _IF.pack(0, 0, 0, index, 0, 0) + struct.pack(
            "=HHI", 8, 29, 8
        )  # skip stats

        def inspect(seq):
            (one,) = _reply(s, 18, seq, port, link, end)
            _link(one, index, name)

        inspect(first)
        # Read both families twice between two live link checks. Neither
        # single-family dump claims an atomic cross-family snapshot.
        first_pass = {}
        for offset, family in enumerate((_INET, _INET6, _INET, _INET6), 1):
            found, frames = [], []
            req = _ADDR.pack(family, 0, 0, 0, index)
            for raw in _reply(s, 22, first + offset, port, req, end):
                _check(len(frames) < 512)
                frames.append(raw)
            # Every message header has already passed source, sequence,
            # length, filter and completion checks. Re-use a parse only
            # within this call and only on exact, ordered payload equality.
            if offset > 2 and frames == first_pass[family]:
                continue
            for raw in frames:
                value = _address(raw, index, family)
                if value is not None:
                    found.append(value)
                    _check(len(found) <= 256)
            _check(sorted(found) == expected[(offset - 1) % 2])
            if offset <= 2:
                first_pass[family] = frames
        inspect(first + 5)
        _check(time.clock_gettime(time.CLOCK_BOOTTIME) < end)
