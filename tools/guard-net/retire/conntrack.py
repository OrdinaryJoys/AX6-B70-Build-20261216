# SPDX-License-Identifier: GPL-2.0-only
"""Exact local confirmation for a sealed, already signed ECM inventory.

There is deliberately no dump, general rule parser or wildcard operation here.
All operations are under the caller's deny-only policy and enrollment locks.
"""
import errno
import os
import socket
import struct
import time

from retire import ecm

HDR=struct.Struct('=IHHII')
NLA=struct.Struct('=HH')
GET=0x101
DELETE=0x102
NEW=0x100
ERROR=2


def require(test):
    if not test:
        raise RuntimeError('unconfirmed kernel flow')


def attribute(k,value):
    return NLA.pack(4+len(value),k)+value+b'\0'*(-len(value)%4)


def parse(raw):
    values={}
    while raw:
        length,tag=NLA.unpack_from(raw)
        key=tag & 0x3fff
        end=(length+3)&~3
        require(4<=length<=end<=len(raw) and key not in values)
        values[key]=raw[4:length]
        raw=raw[end:]
    return values


def pair(entry):
    ecm.words(entry)
    v4=entry['family']==4
    af=socket.AF_INET if v4 else socket.AF_INET6
    base=1 if v4 else 3
    def encode(src,sport,dst,dport):
        ip=attribute(base,socket.inet_pton(af,entry[src]))+attribute(base+1,socket.inet_pton(af,entry[dst]))
        proto=(attribute(1,bytes([entry['protocol']]))+attribute(2,struct.pack('!H',entry[sport]))
               +attribute(3,struct.pack('!H',entry[dport])))
        return attribute(0x8001,ip)+attribute(0x8002,proto)
    return af,encode('src','sport','dst','dport'),encode('dst','dport','translated','tport')


def exchange(entry,deadline,remove=False):
    af,orig,reply=pair(entry)
    identity=struct.pack('!I',entry['cta_id'])
    req=attribute(0x8001,orig)
    if remove:
        # In ctnetlink_del_conntrack a request without a tuple can mean
        # "flush". Verify the complete, closed set of attributes up front.
        req+=attribute(12,identity)
        require(parse(req)=={1:orig,12:identity} and set(parse(orig))=={1,2})
    body=struct.pack('!BBH',af,0,0)+req
    seq=int.from_bytes(os.urandom(4),'big') or 1
    typ,flags=(DELETE,5) if remove else (GET,1)
    buf=HDR.pack(16+len(body),typ,flags,seq,0)+body
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,12) as nl:
        nl.bind((0,0))
        port=nl.getsockname()[0]
        remaining=deadline-time.monotonic()
        require(remaining>0)
        nl.settimeout(min(.12,remaining))
        require(nl.sendto(buf,(0,0))==len(buf))
        msg,control,more,addr=nl.recvmsg(65536)
        require(not more and not control and addr==(0,0) and time.monotonic()<deadline)
    total,kind,flags,number,pid=HDR.unpack_from(msg)
    require(total==len(msg) and (number,pid)==(seq,port))
    if kind==ERROR:
        require(total>=36 and msg[20:36]==buf[:16])
        code=struct.unpack_from('=i',msg,16)[0]
        if code==-errno.ENOENT and not remove:
            return None
        require(remove and code==0)
        return True
    require(not remove and kind==NEW and msg[16:20]==body[:4])
    attrs=parse(msg[20:])
    require(attrs[1]==orig and attrs[2]==reply and attrs.get(18,b'\0\0')==b'\0\0'
            and len(attrs[12])==4)
    return int.from_bytes(attrs[12],'big')


def validate(entries,done,deadline):
    # A first request needs both the signed ID and the translated reply.
    # Missing entries are allowed only on resuming an already acknowledged row.
    for row in entries:
        ident=exchange(row,deadline)
        require(ident==row['cta_id'] or ident is None and row['serial'] in done)


def affected(entries,denied):
    # Never classify on the translated address alone. It can be shared
    # by many clients and is not evidence of a revoked endpoint.
    return [v for v in entries if v['src'] in denied or v['dst'] in denied]


def supplemental(flows,rows,denied):
    # Non-accelerated conntracks have no ECM serial. A private ordinal is
    # used only to reuse wire validation. These rows never enter the driver.
    require(type(rows) is list and len(rows)<=128)
    result=[]
    for i,row in enumerate(rows,1):
        require(type(row) is dict and 'serial' not in row)
        result.append(dict(row,serial=i))
    require(result==affected(result,denied))
    keys=[ecm.words(e)[4:52] for e in flows+result]
    ids=[e['cta_id'] for e in flows+result]
    require(len(set(keys))==len(set(ids))==len(keys))
    return result


def finish(entries,denied,deadline,*,erase):
    # Only endpoints already quarantined by the signed local roster.
    # Never delete the conntrack of an unrelated decelerated flow.
    for row in affected(entries,denied):
        ident=exchange(row,deadline)
        if ident is not None:
            require(erase and ident==row['cta_id'])
            require(exchange(row,deadline,True) is True)
            require(exchange(row,deadline) is None)
