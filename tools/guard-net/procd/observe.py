# SPDX-License-Identifier: GPL-2.0-only
"""Verify a single generation across locally supervised processes.

Only trusted local adapters supply service() and the pinned executable paths.
The caller separately checks route/port ownership, DNS probes and nft state.
"""
import os
# Target CPython ships the standard SHA-2 backend. Avoid loading a
# second general-purpose crypto provider into the resident monitor.
try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256
from pathlib import Path
import re
import stat
from contextlib import ExitStack
import select
import socket
import struct
from joint_gate import Ready, JointHold


def ensure(value):
    if not value:
        raise JointHold('process evidence')


def _read(path, limit):
    with path.open('rb') as f:
        data = f.read(limit + 1)
    ensure(0 < len(data) <= limit)
    return data


def _process(item, key, tag, binary, *, mode=None, uid=None):
    pid = item.get('pid')
    ensure(item.get('running') is True and type(pid) is int and 1 < pid < 2**31)
    ensure(type(item.get('incarnation')) is int and item['incarnation'] > 0)
    folder = Path('/proc')/str(pid)
    ensure(binary.is_absolute() and os.path.samefile(binary, folder/'exe'))
    environ = _read(folder/'environ', 65536).split(b'\0')
    def bound(k, v):
        ensure(item['env'].get(k) == v)
        ensure([s for s in environ if s.startswith(k.encode()+b'=')] == [f'{k}={v}'.encode()])
    bound(key, tag)
    if uid is not None:
        bound('AX6_GUARD_MODE', mode)
        meta = {}
        for line in _read(folder/'status', 65536).decode().splitlines():
            k, _, v = line.partition(':')
            meta[k] = v.split()
        expected = str(uid)
        ensure(meta['Uid'] == meta['Gid'] == [expected]*4)
        ensure(len(meta['Groups']) <= 2 and set(meta['Groups']).issubset({expected}))
        ensure(meta['NoNewPrivs'] == ['1'])
        for flag in ('CapInh','CapPrm','CapEff','CapAmb'):
            ensure(int(meta[flag][0], 16) == 0)
    return pid


_V4=socket.AF_INET
_V6=socket.AF_INET6
_TCP=socket.IPPROTO_TCP
_UDP=socket.IPPROTO_UDP
_LOOP={_V4:socket.inet_pton(_V4,'127.0.0.1')+bytes(12),
       _V6:socket.inet_pton(_V6,'::1')}


def listener(pid, port, uid, protocol='tcp', *, family=4):
    """Match one supervised process's loopback socket in this netns."""
    ensure(protocol in ('tcp','udp') and family in (4,6))
    af=_V4 if family==4 else _V6
    proto=_TCP if protocol=='tcp' else _UDP
    return _owned({(af,proto,port):(pid,uid,_LOOP[af])})


def _applied(path, tag, *, profile='Z'):
    st = path.lstat()
    ensure(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
           and not st.st_mode & 0o022)
    raw = _read(path, 8192)
    fields = raw.decode().splitlines()
    ensure(len(fields) == 15 and raw.endswith(b'\n'))
    ensure(fields[10] == 'generation=' + sha256(('\n'.join(fields[:10])+'\n').encode()).hexdigest())
    ensure(raw == ('\n'.join(fields)+'\n').encode())
    if profile == 'P':
        ensure(fields[0] in ('en_mode=redir-host', 'en_mode=fake-ip')
               and fields[3] in ('enable_udp_proxy=0', 'enable_udp_proxy=1')
               and fields[4] in ('enable_v6_udp_proxy=0', 'enable_v6_udp_proxy=1')
               and fields[8] in ('router_self_proxy=0', 'router_self_proxy=1')
               and fields[9] in ('enable_redirect_dns=0', 'enable_redirect_dns=1'))
    else:
        ensure(fields[0] == 'en_mode=redir-host' and fields[3:5] == ['enable_udp_proxy=0', 'enable_v6_udp_proxy=0']
               and fields[8:10] == ['router_self_proxy=0', 'enable_redirect_dns=0'])
    ensure(fields[11] == 'applied=' + fields[10].split('=')[1])
    ensure(re.fullmatch(r'published_at=[0-9]+', fields[12]))
    ensure(fields[13:] == ['request_id='+tag, 'owner=start'])
    return raw


def _scope(root):
    ids = []
    for kind in ('pid', 'net'):
        st = (root / 'ns' / kind).stat()
        ids.extend((st.st_dev, st.st_ino))
    return tuple(ids)


def _start(raw, pid):
    # Field 2 (comm) can contain spaces and right parentheses.
    head, end, tail = raw.rpartition(b') ')
    fields = tail.split()
    ensure(end and head.startswith(str(pid).encode() + b' (')
           and len(fields) >= 20 and fields[0] not in (b'Z', b'X', b'x')
           and fields[19].isdigit() and int(fields[19]) > 0)
    return int(fields[19])


def observe_service(tag, mode, service, binaries, effective, dns_probe, policy_probe, resolver_port, *, proxy_listener=listener, bundle=None):
    """All services must share the trusted local observer's PID and net namespaces."""
    with ExitStack() as cleanup:
        alive = select.poll()
        def readback():
            scope = _scope(Path('/proc/self'))
            boot = _read(Path('/proc/sys/kernel/random/boot_id'), 64).decode('ascii').strip()
            items = [service(name) for name in
                     ('openclash', 'openclash-watchdog', 'ax6-guard-resolver')]
            starts, keys = [], []
            for item in items:
                pid = item.get('pid')
                ensure(type(pid) is int and 1 < pid < 2**31)
                fd = os.pidfd_open(pid)
                cleanup.callback(os.close, fd)
                alive.register(fd, select.POLLIN)
                st = os.fstat(fd)
                keys.extend((st.st_dev, st.st_ino))
                folder = Path('/proc') / str(pid)
                ensure(_scope(folder) == scope)
                starts.append(_start(_read(folder / 'stat', 8192), pid))
            ensure(len(set(zip(keys[::2], keys[1::2]))) == 3)
            c = _process(items[0], 'AX6_CORE_TX', tag, binaries[0], mode=mode, uid=51951)
            w = _process(items[1], 'AX6_WD_TX', tag, binaries[1])
            r = _process(items[2], 'AX6_RESOLVER_TX', tag, binaries[2], mode=mode, uid=51952)
            if bundle is not None:
                ensure(bundle(c,r,mode,resolver_port) is True)
            else:
                ensure(proxy_listener(c, 7890 if mode == 'proxy' else 7892, 51951))
                ensure(listener(r, resolver_port, 51952, 'udp') and listener(r, resolver_port, 51952))
            record = Ready(tag, mode, c, items[0]['incarnation'], w, r, 51951, 51952,
                           True, True, items[1]['incarnation'], items[2]['incarnation'],
                           tuple(starts), tuple(keys), scope, boot)
            return record, _applied(effective, tag)
        first = readback()
        # A combined descriptor check includes core DNS and all resolver
        # sockets. The supervisor performs the eight canaries separately.
        ensure(not alive.poll(0))
        if dns_probe is None:
            ensure(bundle is listeners)
        else:
            ensure(dns_probe() is True)
        ensure(policy_probe() is True)
        ensure(readback() == first and not alive.poll(0))
        return first[0]


def proxy_socket(pid, port, uid):
    # The core may use a single dual-stack wildcard socket.
    return _owned({(af,_TCP,port):(pid,uid,bytes(16)) for af in (_V4,_V6)},
                  optional=(_V4,_TCP,port))


def listeners(core,resolver,mode,port):
    """One listener dump per protocol/family after service netns checks."""
    ensure(mode in ('proxy','redirect') and port==1053 and core!=resolver)
    proxy=7890 if mode=='proxy' else 7892
    expected={(af,proto,port):(resolver,51952,_LOOP[af])
              for proto in (_TCP,_UDP) for af in (_V4,_V6)}
    for proto in (_TCP,_UDP):
        expected[_V4,proto,7874]=(core,51951,_LOOP[_V4])
        expected[_V6,proto,7874]=None  # No IPv6 upstream bind is permitted.
    for af in (_V4,_V6):
        expected[af,_TCP,proxy]=(core,51951,bytes(16))
    return _owned(expected,optional=(_V4,_TCP,proxy))


def _owned(expected,optional=None):
    """Validate address, owner and FD inode afresh, without walking all flows."""
    from retire import sessions
    owners={}
    seen=set()
    inodes=set()
    def match(msg,af,proto):
        number,peer=struct.unpack_from('!HH',msg,4)
        key=(af,proto,number)
        if key not in expected:
            return
        entry=expected[key]
        ensure(entry is not None and key not in seen and not peer)
        pid,uid,host=entry
        owner,inode=struct.unpack_from('=II',msg,64)
        ensure(owner==uid and inode and inode not in inodes and msg[8:24]==host)
        seen.add(key)
        inodes.add(inode)
        owners.setdefault(pid,set()).add(b'socket:[%d]'%inode)
    try:
        sessions.bound(dict.fromkeys(k[:2] for k in expected),match)
    except (OSError,RuntimeError) as exc:
        raise JointHold('incomplete socket evidence') from exc
    ensure(all(k in seen or k==optional or v is None for k,v in expected.items()))
    for pid,targets in owners.items():
        folder=os.open('/proc/'+str(pid)+'/fd',os.O_DIRECTORY|os.O_RDONLY)
        try:
            for name in os.listdir(folder):
                try:
                    targets.discard(os.readlink(name.encode('ascii'),dir_fd=folder))
                    if not targets:
                        break
                except FileNotFoundError:
                    pass
            ensure(not targets)
        finally:
            os.close(folder)
    return True
