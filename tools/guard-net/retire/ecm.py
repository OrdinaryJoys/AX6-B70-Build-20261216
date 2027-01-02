# SPDX-License-Identifier: GPL-2.0-only
"""NSS-only AX6ECM5 adapter. Never fall back from an unknown driver to software.

The 032 patch supports controlled boot-fence sealing and epoch-gated unsealing
once all pending transactions drain. A boot fence is opt-in and only for
policies that require every packet traversing the guarded router to be checked.
The driver observes software queueing and correlated raw ACKs. Only separate,
fresh, signed residency and endpoint evidence may complete the transaction.
"""
import ipaddress
import os
from pathlib import Path
import re
import stat
import struct
import time

PATH=Path('/sys/module/ecm/parameters/ax6_guard')
NSS={'ecm','qca_nss_drv'}
OTHER={'qca_nss_ecm','fast_classifier','shortcut_fe','shortcut_fe_ipv6',
       'qca_nss_ppe','qca_nss_ppe_drv','ppe_drv','sfe_ipv4','sfe_ipv6','nf_flow_table_hw'}


def expect(condition):
    if not condition:
        raise RuntimeError('unverified acceleration state')


def profile():
    modules={r.split()[0] for r in Path('/proc/modules').read_text().splitlines() if r}
    sysfs=set(os.listdir('/sys/module'))
    known=NSS|OTHER
    expect(not (modules|sysfs)&OTHER)
    if not (modules|sysfs)&NSS:
        # An AX6 starting up must not enroll as a software router while its
        # modules are waiting to load. The rescue kernel is a different ABI.
        # AX6 DT and immutable module tree are independent evidence. Never
        # downgrade a known hardware platform while ECM is still starting.
        for name in ('/sys/firmware/devicetree/base/compatible','/proc/device-tree/compatible'):
            try:
                board=Path(name).read_bytes().split(b'\0')
                expect(not any(v.startswith((b'redmi,ax6',b'qcom,ipq8074')) for v in board))
            except FileNotFoundError:
                pass
        root=Path('/lib/modules')/os.uname().release
        for folder in (root,Path('/rom/lib/modules')/os.uname().release):
            try:
                children=os.listdir(folder)
            except FileNotFoundError:
                continue
            expect(not any(n.startswith(('ecm.ko','qca-nss-drv.ko','qca_nss_drv.ko')) for n in children))
            # Additional unclassified layouts cannot be certified by this adapter.
            expect(not any((folder/n).is_dir() for n in children))
        return 'software'
    expect((modules&known)==(sysfs&known)==NSS)
    return 'nss'


AX6_CAP=256


def parse(data):
    expect(type(data) is bytes and 0<len(data)<4096 and data.endswith(b'\n'))
    fields=data[:-1].decode('ascii').split(' ')
    expect(14<=len(fields)<=14+AX6_CAP and fields[0]=='AX6ECM5'
           and re.fullmatch('[a-f0-9]{32}',fields[1]) and int(fields[1],16))
    def number(v):
        expect(re.fullmatch(r'(?:-1|0|[1-9][0-9]{0,8})',v))
        return int(v)
    values=list(map(number,fields[2:14]))
    sealed,total,a4,p4,d4,a6,p6,d6,mc,bad,count,complete=values
    expect(sealed in (0,1) and -1<=total<=AX6_CAP and not bad and 0<=complete<=count<=AX6_CAP
           and (total>=count or total==-1 and count==0)
           and (sealed or total==-1) and len(fields)==14+count
           and min(a4,p4,d4,a6,p6,d6,mc)>=0)
    rows={}
    for field in fields[14:]:
        expect(re.fullmatch('[a-f0-9]{8}:[46]:[0-7]',field))
        serial,af,flags=field.split(':')
        i=int(serial,16)
        expect(i and i not in rows and int(flags) in (0,1,3,5,7))
        rows[i]=(int(af),int(flags))
    expect(sum(flags==7 for af,flags in rows.values())==complete)
    return dict(generation=fields[1],sealed=bool(sealed),expected=total,active=(a4,a6),
                pending=(p4,d4,p6,d6,mc),rows=rows,complete=complete)


def _open(flags):
    expect(os.geteuid()==0 and os.path.samefile('/proc/self/ns/net','/proc/1/ns/net'))
    fd=os.open(PATH,flags|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        expect(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
               and stat.S_IMODE(st.st_mode)==0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


def status():
    fd=_open(os.O_RDONLY)
    try:
        raw=os.read(fd,4096)
        expect(not os.read(fd,1))
        parse(raw)
        return raw
    finally:
        os.close(fd)


def _write(epoch,command):
    raw=(epoch+' '+command).encode('ascii')
    fd=_open(os.O_WRONLY)
    try:
        expect(os.write(fd,raw)==len(raw))
    finally:
        os.close(fd)


def seal(epoch,verified):
    state=parse(status())
    expect(state['generation']==epoch and state==verified)
    if not state['sealed']:
        _write(epoch,'seal')
    after=parse(status())
    expect(after['generation']==epoch and after['sealed'])


def unseal(epoch):
    state=parse(status())
    expect(state['generation']==epoch and state['sealed'] and not any(state['pending']))
    _write(epoch,'unseal')
    after=parse(status())
    expect(after['generation']!=epoch and not after['sealed'] and after['expected']==-1)
    return after


def words(record):
    # Host-order words as seen by NSS. For IPv4 this is FROM to TO_NAT.
    # Retain the original and translated source, zone and CTA_ID in the
    # signed transcript. Do not invent a DNAT or IPv6 NAT correspondence.
    expect(type(record) is dict and set(record)=={'serial','family','protocol','src','sport',
           'dst','dport','translated','tport','zone','cta_id'})
    def num(k,limit):
        v=record[k]
        expect(type(v) is int and 0<v<=limit)
        return v
    serial=num('serial',2**32-1)
    af=num('family',6)
    protocol=num('protocol',17)
    num('cta_id',2**32-1)
    expect(af in (4,6) and protocol in (6,17) and type(record['zone']) is int and record['zone']==0)
    def addr(k):
        v=record[k]
        expect(type(v) is str and 0<len(v)<=45 and '%' not in v)
        a=ipaddress.ip_address(v)
        expect(a.version==af and str(a)==v and not (a.is_multicast or a.is_loopback
               or a.is_unspecified or a.is_reserved or a.is_link_local or getattr(a,'ipv4_mapped',None)))
        return a.packed.ljust(16,b'\0')
    src,dst,mapped=map(addr,('src','dst','translated'))
    sport,dport,tport=(num(k,65535) for k in ('sport','dport','tport'))
    expect(src!=dst and mapped!=dst and (af==4 or (src,sport)==(mapped,tport)))
    return struct.pack('!IIIII',serial,af,protocol,sport,dport)+src+dst+struct.pack('!I',tport)+mapped


def inventory(entries):
    expect(type(entries) is list and len(entries)<=AX6_CAP)
    encoded=[words(r) for r in entries]
    ids=[v[:4] for v in encoded]
    expect(ids==sorted(set(ids)) and len({v[4:52] for v in encoded})==len(encoded)
           and len({r['cta_id'] for r in entries})==len(entries))
    return encoded


def match(raw,epoch,entries,*,complete,preview=False):
    state=parse(raw)
    expect(state['generation']==epoch and (state['sealed'] or
           (preview and not complete and state['expected']==-1)))
    ids=[r['serial'] for r in entries]
    expect(list(state['rows'])==ids[:len(state['rows'])])
    for row in entries[:len(state['rows'])]:
        expect(state['rows'][row['serial']][0]==row['family'])
    if complete:
        # P1-5 / RT-K-04: decouple retirement completion from unrelated bridged,
        # non-ported, DNAT, or multicast NSS flows that ax6_match() intentionally
        # leaves accelerated; require all targeted entries ACKed and zero pending.
        expect(state['expected']==state['complete']==len(entries)
               and not any(state['pending']))
    return state


def preflight(epoch,entries,deadline,*,preview=False):
    """Reject stale first submissions before pinning the immutable inventory."""
    data=inventory(entries)
    raw=status()
    state=match(raw,epoch,entries,complete=False,preview=preview)
    if state['expected']==-1:
        expect(not any(state['pending']) and all(
            sum(r['family']==af for r in entries)<=n for n,af in zip(state['active'],(4,6))))
        for item in data:
            expect(time.monotonic()<deadline)
            _write(epoch,'probe '+item.hex())
        expect(time.monotonic()<deadline and status()==raw)
    else:
        expect(state['expected']==len(entries))
    return state


def retire(epoch,entries,deadline):
    data=inventory(entries)
    current=match(status(),epoch,entries,complete=False)
    if current['expected']==-1:
        expect(not any(current['pending']) and all(
            sum(r['family']==af for r in entries)<=n for n,af in zip(current['active'],(4,6))))
        expect(time.monotonic()<deadline)
        _write(epoch,'begin '+str(len(entries)))
        current=match(status(),epoch,entries,complete=False)
    expect(current['expected']==len(entries))
    for item in data[len(current['rows']):]:
        expect(time.monotonic()<deadline)
        _write(epoch,'retire '+item.hex())
    # No automatic resubmission. Accept asynchronous and reversed ACKs.
    while time.monotonic()<deadline:
        raw=status()
        state=match(raw,epoch,entries,complete=False)
        if state['complete']==len(entries) and not any(state['pending']):
            match(raw,epoch,entries,complete=True)
            expect(status()==raw)
            return raw
        time.sleep(.025)
    raise TimeoutError('retirement still pending')
