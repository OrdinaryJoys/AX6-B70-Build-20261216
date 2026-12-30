# SPDX-License-Identifier: GPL-2.0-only
"""Fresh per-call NFT_MSG_GETGEN query, never a stream or event counter."""
import os
import socket
import struct

# Locked Linux uapi/linux/netfilter/nf_tables.h. A short response, wrong
# namespace, error or ambiguity invalidates the tick. No guessed generations.
HDR=struct.Struct('=IHHII')
GEN=struct.Struct('!BBH')
TLV=struct.Struct('=HH')
GET=0xa10
NEW=0xa0f


def check(ok):
    if not ok:
        raise RuntimeError('unconfirmed ruleset generation')


def parse(buf,seq,port):
    check(28<=len(buf)<=256)
    length,kind,flags,sender,id_=HDR.unpack_from(buf)
    check((length,kind,flags,sender,id_)==(len(buf),NEW,0,seq,port))
    family,version,low=GEN.unpack_from(buf,16)
    check(not family and not version)
    fields={}
    pos=20
    while pos<len(buf):
        size,tag=TLV.unpack_from(buf,pos)
        end=pos+size
        check(4<size and end<=len(buf) and tag in (1,2,3) and tag not in fields)
        fields[tag]=buf[pos+4:end]
        pos=(end+3)&~3
    check(pos==len(buf) and set(fields)=={1,2,3} and len(fields[1])==len(fields[2])==4
          and int.from_bytes(fields[2],'big')==os.getpid() and fields[3].endswith(b'\0'))
    current=int.from_bytes(fields[1],'big')
    check(current>0 and low==current&0xffff)
    return current


def query():
    # A new unicast endpoint cannot inherit an older observation.
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,12) as s:
        s.settimeout(.1)
        s.bind((0,0))
        port,_=s.getsockname()
        seq=int.from_bytes(os.urandom(4),'big') or 1
        msg=HDR.pack(20,GET,1,seq,port)+GEN.pack(0,0,0)
        check(s.sendto(msg,(0,0))==len(msg))
        buf,ancillary,flags,source=s.recvmsg(257)
        check(not ancillary and not flags and source==(0,0))
        ns=os.stat('/proc/self/ns/net')
        return ns.st_dev,ns.st_ino,parse(buf,seq,port)


class Window:
    """Bounded to one health tick, with a full read on each side of commit.

    Dynamic and timed objects outside our two lease sets forbid reuse. The
    immutable digest is never carried across a publication or a new tick.
    """
    def __init__(self,reader):
        self.reader=reader
        self.reset()

    def reset(self):
        self.key=None
        self.saved=None

    def consistent(self):
        check(self.key is not None and query()==self.key)

    def snapshot(self):
        key=query()
        if self.key is None:
            self.key=key
        check(key==self.key)
        if self.saved is not None:
            return self.saved
        result,static=self.reader()
        self.consistent()
        if static:
            self.saved=result
        return result
