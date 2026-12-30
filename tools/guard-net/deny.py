# SPDX-License-Identifier: GPL-2.0-only
"""Local, deny-only adapter. No controller credentials, outbound RPC or unlock.

A trusted provisioning process passes three independent dual-signed responses
over anonymous pipes. The first attests an *external* assignment barrier. The
remaining two are full authoritative snapshots, before and after publication.
Nothing here verifies the physical datapath or allows deleting a denial.
"""
import base64
import dataclasses
import os
import secrets
import select
import stat
import sys
import time

from retire import zt_dynamic as z
import verify_approval


def send(payload,deadline):
    # Never block an enrollment lock indefinitely on a stalled reader.
    was=os.get_blocking(1)
    try:
        os.set_blocking(1,False)
        offset=0
        while offset<len(payload):
            left=deadline-time.monotonic()
            z.require(left>0 and select.select([],[1],[],left)[1],'writer timeout')
            try:
                sent=os.write(1,payload[offset:])
            except BlockingIOError:
                continue
            z.require(sent>0,'short pipe')
            offset+=sent
    finally:
        os.set_blocking(1,was)


def exchange(q, deadline):
    # One outstanding challenge. Reject unsolicited extra frames and short EOF.
    end=min(deadline,time.monotonic()+3)
    send(z.encode(q)+b'\n',end)
    raw=bytearray()
    while not raw.endswith(b'\n'):
        remaining=end-time.monotonic()
        z.require(remaining>0 and select.select([0],[],[],remaining)[0], 'response timeout')
        part=os.read(0,4096)
        z.require(part and len(raw)+len(part)<=96000,'response length')
        raw.extend(part)
    obj=z.decode(bytes(raw))
    z.require(set(obj)=={'message','policy','witness'} and z.encode(obj)+b'\n'==raw,'frame')
    return base64.b64decode(obj.pop('message'),validate=True),z.encode(obj)


def apply(rt, *, cold=False):
    if not cold:
        # Close before parsing the roster. Bad local input may not postpone
        # revocation, nor resurrect a prior successful snapshot after abort.
        rt.event('revoke')
        (rt.RUN/'denial.confirmed').unlink(missing_ok=True)
    here=rt.TRUST
    path=here/'roster.json'
    if cold:
        try:
            here.lstat()
        except FileNotFoundError:
            return
        rt.check_dir(here)
        try:
            (here/'denials').lstat()
            rt.check_dir(here/'denials')
            (here/'denials'/'pending').lstat()
        except FileNotFoundError:
            return
    rt.check_dir(here)
    roster=rt.read(path,32768)
    cfg=z.decode(roster)
    z.require(set(cfg)=={'network','device','principals'},'scope')
    pins=tuple(z.Principal(**p) for p in cfg['principals'])
    journal=here/'denials'
    journal.mkdir(mode=0o700,exist_ok=True)
    rt.check_dir(journal)
    def read():
        if ('inet',z.TABLE) not in rt.tables():
            return z.ABSENT
        return rt.run(rt.NFT,'-j','list','table','inet',z.TABLE)
    def commit(data):
        rt.run(rt.NFT,'-f','-',body=data)
        return True
    def abort_on_change():
        z.require(rt.read(path,32768)==roster and rt.epoch()==generation and not rt.live(rt.UID),
                  'authority or ownership changed')
    def protected():
        abort_on_change()
        return (time.monotonic()<deadline and keys()==initial and proof_verified)
    def keys():
        return rt.read(here/'policy.pub',512),rt.read(here/'witness.pub',512)
    def verify(raw,proof):
        signatures=z.decode(proof)
        return (set(signatures)=={'policy','witness'} and
                all(check(role,raw,base64.b64decode(signatures[role],validate=True))
                    for role in ('policy','witness')))
    def snapshot(token):
        return exchange(dict(anchor=adapter.anchor,challenge=token,purpose='ax6-dynamic-deny-v1'),deadline)
    adapter=z.Dynamic(journal,cfg['network'],cfg['device'],pins,snapshot=snapshot,
                      verify=verify,protected=protected,read=read,commit=commit)
    with rt.lock('writer'):
        try:
            rt.invalidate()
        finally:
            rt.close()
        generation=rt.epoch()
        if cold:
            # Local replay can only add previously recorded drops. A partial
            # existing table must never be treated as an empty new instance.
            raw=z.read_file(journal/'pending')
            _,_,prior,target=adapter._journal(raw)
            current=adapter._state()
            if current is None:
                commit(z._setup(adapter.device)+z._add(target))
            elif current!=target:
                z.require(current==prior,'unknown table')
                commit(z._add(tuple(t-c for t,c in zip(target,current))))
            z.require(adapter._state()==target,'cold readback')
            return
    z.require(all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0,1)),'anonymous pipe transport')
    initial=keys()
    check=verify_approval.verifier(['/usr/bin/usign'],*initial)
    deadline=time.monotonic()+12
    anchor=dict(anchor=adapter.anchor,challenge=secrets.token_hex(32),purpose='ax6-external-deny-barrier-v1')
    raw,proof=exchange(anchor,deadline)
    proof_verified=raw==z.encode(dict(anchor,protected=True)) and verify(raw,proof)
    z.require(protected(),'external barrier not attested')
    outcome=adapter.refresh()
    z.require(protected(),'post-check')
    with rt.lock('writer'):
        z.require(protected(),'final authorization drift')
        raw=z.read_file(journal/'pending')
        current,_,prior,target=adapter._journal(raw)
        z.require(outcome.epoch==current and prior==target and adapter._state()==target,
                  'final snapshot drift')
        if outcome.state=='SOFTWARE_OBSERVED':
            z.write_file(rt.RUN/'denial.confirmed',z.encode([rt.digest(roster),rt.digest(raw)]))
    result=dataclasses.asdict(outcome)
    result['denied_count']=len(result.pop('denied_nodes'))
    send(z.encode(result)+b'\n',deadline)
