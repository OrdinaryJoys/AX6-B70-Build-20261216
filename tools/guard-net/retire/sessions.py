# SPDX-License-Identifier: GPL-2.0-only
"""Read-only SOCK_DIAG census before *new* proxy authorization.

Timeout sets stop forwarding but don't invalidate a TCP socket. A later
lease must not deliver buffered requests from the preceding authorization.
No socket destruction, process signals, conntrack changes or wildcard deletes.
"""
import os
import socket
import struct
import time

PROXY=51951
PORTS=(7890,7892)
NETLINK_SOCK_DIAG=4
SOCK_DIAG_BY_FAMILY=20
MULTI=2
NLMSG_DONE=3
TCP_LISTEN=10
TCP_TIME_WAIT=6
TCP_FIN_WAIT1=4
TCP_FIN_WAIT2=5
MAX_BYTES=4*1024*1024
HEADER=struct.Struct('=IHHII')


def require(ok):
    if not ok:
        raise RuntimeError('proxy session drain unconfirmed')


def local(addr,family):
    if family==socket.AF_INET:
        return addr[0]==127 and addr[4:]==bytes(12)
    return addr==bytes(15)+b'\1' or addr[:13]==bytes(10)+b'\xff\xff\x7f'


INFO = 2  # INET_DIAG_INFO, stable fields from include/uapi/linux/tcp.h
ATTR = struct.Struct('=HH')


class _NeedInfo(RuntimeError):
    """The fixed header is compatible with FIN but is insufficient on its own."""


def _bare_fin(msg, inbound):
    # FIN_WAIT1 is set before tcp_send_fin(). The write queue alone cannot
    # establish whether its last sequence byte is user payload. Require the
    # unsent FIN shape observed behind the closed barrier on both kernels.
    pos = 72
    info = None
    while pos < len(msg):
        require(pos+4 <= len(msg))
        length, kind = ATTR.unpack_from(msg, pos)
        require(4 <= length <= len(msg)-pos)
        if kind & 0x3fff == INFO:
            require(kind == INFO and info is None and length >= 4+216)
            info = msg[pos+4:pos+length]
        pos += (length+3) & ~3
    require(pos == len(msg))
    if info is None:
        raise _NeedInfo('missing TCP_INFO')
    require(info[0] == TCP_FIN_WAIT1)
    unacked, = struct.unpack_from('=I', info, 24)
    acked, = struct.unpack_from('=Q', info, 120)
    unsent, = struct.unpack_from('=I', info, 144)
    sent, retrans = struct.unpack_from('=QQ', info, 200)
    # A client opening the egress connection also receives an ACK for SYN.
    # Retransmits or an unprovable accounting mismatch keep admission closed.
    require(unacked == 0 and unsent == 1 and retrans == 0)
    require(acked == sent + (0 if inbound else 1))


_PORTS=struct.Struct('!HH')
_COUNTERS=struct.Struct('=IIII')


def inspect(msg,family):
    # Fixed inet_diag_msg followed by optional attributes. In particular
    # the receive queue of a listening stream is the pending accept count.
    require(len(msg)>=72 and msg[0]==family)
    state=msg[1]
    if state==TCP_TIME_WAIT:
        return None  # No application data can be queued in TIME_WAIT.
    port,peer=_PORTS.unpack_from(msg,4)
    pending,unacked,uid,inode=_COUNTERS.unpack_from(msg,56)
    if state==TCP_LISTEN:
        if port in PORTS:
            require(uid==PROXY and not pending)
            return port
        return None
    # 6.12 reports uid 0 for an orphan. 6.18 can retain sk_uid while
    # sk_set_socket(NULL) clears only the inode. Neither UID alone suffices.
    if not inode and uid in (0,PROXY) and (port in PORTS or peer==443):
        if state==TCP_FIN_WAIT1:
            require(not pending and unacked==1)
            _bare_fin(msg, port in PORTS)
            return None
        if state==TCP_FIN_WAIT2:
            require(not pending and not unacked)
            return None
        # Never waive data-bearing, accepted or incomplete connections.
        require(not (peer==443 and (pending or unacked)))
    if uid==PROXY or port in PORTS:
        # May include a SYN request without an accepted socket inode.
        # A loopback controller/DNS interaction never traverses the gate.
        require(local(msg[8:24],family) and local(msg[24:40],family)
                and port not in PORTS)
    return None


def packet(data,source,flags,seq,pid,family,seen,visit=None,pending=None):
    require(data and not flags and source==(0,0))
    pos=0
    while pos<len(data):
        require(len(data)-pos>=HEADER.size)
        size,kind,mask,nonce,owner=HEADER.unpack_from(data,pos)
        require(mask==MULTI and nonce==seq and owner==pid and
                HEADER.size<=size<=len(data)-pos)
        body=data[pos+HEADER.size:pos+size]
        pos+=(size+3)&~3
        require(pos<=len(data))
        if kind==NLMSG_DONE:
            require(body==bytes(4) and pos==len(data))
            return True
        require(kind==SOCK_DIAG_BY_FAMILY)
        if visit is not None:
            visit(body,family)
            continue
        try:
            port=inspect(body,family)
        except _NeedInfo:
            # Only the initial read of idle() may defer a decision. Bind
            # the family, tuple, interface, both cookie words and counters.
            key=(family,body[4:52])
            require(pending is not None and len(pending)<1024 and
                    body[44:52] not in (bytes(8), b'\xff'*8) and key not in pending)
            pending[key]=body[56:72]
            continue
        if port:
            seen.add(port)
    return False


def _dump(queries,seen,visitor,budget,end,*,pending=None,detail=False):
    """One dedicated socket per observation. Replies are never cached."""
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,NETLINK_SOCK_DIAG) as sock:
        sock.bind((0,0))
        pid,_=sock.getsockname()
        seq=int.from_bytes(os.urandom(4),'little')
        for family,protocol,states in queries:
            seq=((seq+1)&0xffffffff) or 1
            # Kernel-filter detail by state, never enrich all established
            # connections or continuous listener / UDP ownership checks.
            ext = (1 << (INFO-1)) if detail else 0
            qry=struct.pack('=BBBxI48x',family,protocol,ext,states)
            request=HEADER.pack(HEADER.size+len(qry),SOCK_DIAG_BY_FAMILY,0x301,seq,pid)+qry
            left=end-time.monotonic()
            require(left>0)
            sock.settimeout(min(.1,left))
            require(sock.sendto(request,(0,0))==len(request))
            def receive(body,af):
                require(len(body)>=72 and body[0]==af and states==(1<<body[1]))
                visitor(body,af,protocol)
            while True:
                left=end-time.monotonic()
                require(left>0)
                sock.settimeout(left)
                data,control,flags,source=sock.recvmsg(65536)
                budget-=len(data)
                require(not control and budget>=0)
                if packet(data,source,flags,seq,pid,family,seen,
                          receive if visitor is not None else None,pending):
                    break
    require(time.monotonic()<end)
    return budget


def bound(queries,visitor):
    """Filter listeners in-kernel. Never use this narrower view for drain."""
    _dump(((af,proto,1<<(TCP_LISTEN if proto==socket.IPPROTO_TCP else 7))
           for af,proto in queries),None,visitor,1024*1024,time.monotonic()+.15)


def idle(mode):
    """Any interrupted, inconsistent or oversized dump blocks a new grant."""
    require(mode in ('proxy','redirect'))
    expected=7890 if mode=='proxy' else 7892
    seen=set()
    end=time.monotonic()+.45
    pending={}
    budget=_dump(((af,socket.IPPROTO_TCP,0xffffffff)
                  for af in (socket.AF_INET,socket.AF_INET6)),
                 seen,None,MAX_BYTES,end,pending=pending)
    require(expected in seen)
    if pending:
        families=sorted({af for af,_ in pending})
        def resolve(msg,af,protocol):
            key=(af,msg[4:52])
            # A missing, changed or duplicate candidate cannot clear a hold.
            if key in pending:
                require(pending[key]==msg[56:72])
                pending[key]=None
            inspect(msg,af)
        _dump(((af,socket.IPPROTO_TCP,1<<TCP_FIN_WAIT1) for af in families),
              None,resolve,budget,end,detail=True)
        require(all(row is None for row in pending.values()))
    return True
