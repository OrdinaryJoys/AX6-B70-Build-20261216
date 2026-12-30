# SPDX-License-Identifier: GPL-2.0-only
"""Signed, expiring reconciliation of previously refused local admissions.

There is no controller or trust bootstrap in this module. Two independent
pairs of signers attest the cutover and its final observations. A clearance
cannot create rules, remove a denial, grant a lease or survive a new epoch.
"""
import base64
import json
import socket
import os
from pathlib import Path
import stat
import time
from . import ecm, conntrack
from . import zt_dynamic as z
import verify_approval
import lease

ROLES=('policy','witness','residency','endpoint')
LIFE=120


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _gateway(rt,dev,row,*,continuing=False):
    """Bind the local TAP and live addresses, not only its reusable name."""
    idx=socket.if_nametoindex(dev)
    rt.require((Path('/proc/sys/net/ipv4/conf')/dev/'promote_secondaries').read_bytes()==b'1\n')
    # Keep an independent ip-full check for initial and long inventories.
    # Choose by the signed local address population before making any request.
    # A failing strict read never selects another reader.
    if continuing and max(len(row['v4']),len(row['v6']))<=64:
        from retire import tap
        tap.live(idx,dev,row)
        rt.require(socket.if_nametoindex(dev)==idx)
        return idx
    link,=json.loads(rt.run('/usr/libexec/ip-full','-j','-d','address','show','dev',dev,timeout=.18))
    rt.require(link['ifindex']==idx and link['ifname']==dev and
               {'UP','LOWER_UP'}<=set(link['flags']) and
               link['linkinfo']['info_kind']=='tun' and link['linkinfo']['info_data']['type']=='tap')
    found=[]
    for info in link['addr_info']:
        if info.get('scope')=='link' and info.get('family')=='inet6':
            continue
        rt.require(info['scope']=='global' and info['family'] in ('inet','inet6') and
                   not any(info.get(k) for k in ('tentative','deprecated','dadfailed')))
        found.append(info['local'])
    rt.require(sorted(found)==sorted(row['v4']+row['v6']) and socket.if_nametoindex(dev)==idx)
    return idx


def _denials(rt,*,full,addresses=None,view=None):
    root=rt.TRUST/'denials'
    if _exists(root):
        rt.check_dir(root)
    p=root/'pending'
    roster=rt.TRUST/'roster.json'
    if not _exists(p):
        rt.require(view is None and not _exists(roster))
        if full:
            rt.require(('inet',z.TABLE) not in rt.tables())
        return None
    raw=z.read_file(p)
    spec=rt.read(roster,32768)
    checked=z.encode([rt.digest(spec),rt.digest(raw)])
    rt.require(z.read_file(rt.RUN/'denial.confirmed')==checked)
    if view is None:
        cfg=z.decode(spec)
        dev=z._device(cfg['device'])
        local=z.gateway(z.decode(raw)['members'])
    else:
        # Restrict this shortcut to a single owner and the exact bytes of an
        # already verified roster. Always measure both files, confirmation,
        # TAP lifecycle and current addresses. No verdict is cached.
        rt.require(not full and addresses is None and view[0]==checked)
        _,dev,local=view
    index=_gateway(rt,dev,local,continuing=view is not None)
    stamp=rt.digest(z.encode([rt.digest(checked),index]))
    if full:
        rt.require(set(cfg)=={'network','device','principals'})
        adapter=z.Dynamic(root,cfg['network'],cfg['device'],
                 tuple(z.Principal(**p) for p in cfg['principals']),
                 read=lambda:rt.run(rt.NFT,'-j','list','table','inet',z.TABLE),
                 snapshot=None,verify=None,protected=None,commit=None)
        rev,rows,prior,target=adapter._journal(raw)
        rt.require(rev>0 and prior==target and adapter._state()==target
                   and not any(adapter._members(rows)[2]))
        if addresses is not None:
            addresses.update(target[0]|target[1])
    return stamp


def _keys(rt):
    raw=tuple(rt.read(rt.TRUST/(name+'.pub'),512) for name in ROLES)
    rt.require(len(set(map(verify_approval.public_id,raw)))==len(ROLES))
    return raw


def _check(rt,pair,body,proof):
    sigs=z.decode(proof)
    verify=verify_approval.verifier(['/usr/bin/usign'],*pair)
    rt.require(set(sigs)=={'policy','witness'} and
               all(verify(role,body,base64.b64decode(sigs[role],validate=True))
                   for role in ('policy','witness')))


def _identity(rt,kind,driver,denials,keys,policy):
    ns=os.stat('/proc/self/ns/net')
    return dict(boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                namespace=[ns.st_dev,ns.st_ino],profile=kind,driver=driver,
                pending=denials,epoch=rt.epoch(),rules=policy,
                signers=[rt.digest(b) for b in keys])


def _driver(kind):
    return ecm.parse(ecm.status())['generation'] if kind=='nss' else None


def _settled(rt,kind,driver,entries):
    if kind=='software':
        rt.require(driver is None and not entries)
        return None
    raw=ecm.status()
    ecm.match(raw,driver,entries,complete=True)
    return rt.digest(raw)


def _inventory(rt,driver,generation,entries,*,unstarted=False):
    """Prevent a resumed partial drain from substituting a new wire tuple."""
    msg=z.encode(dict(driver=driver,firmware=generation,flows=entries))
    p=rt.RUN/'nss.inventory'
    if unstarted:
        # An interrupted earlier first attempt may leave a verified file
        # before BEGIN. No replacement after the first kernel reservation.
        rt.require(ecm.parse(ecm.status())['expected']==-1)
        if z.read_file(p)!=msg:
            z.write_file(p,msg)
    rt.require(z.read_file(p)==msg)
    return rt.digest(msg)


def reconcile(rt):
    import deny
    rt.require(all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (0,1)))
    # Serialize long exchanges only against *enrollment*. Stop, revoke and
    # fw4 must always be able to take writer and invalidate this attempt.
    with rt.lock('writer'):
        try:
            rt.invalidate()
        finally:
            rt.close()
        rt.admission_ready()
        rt.check_dir(rt.TRUST)
        keys=_keys(rt)
        kind=ecm.profile()
        driver=_driver(kind)
        quarantined=set()
        pending=_denials(rt,full=True,addresses=quarantined)
        rt.require(kind=='nss' or pending)
        rules=rt.snapshot()
        scope=_identity(rt,kind,driver,pending,keys,rules)
        cutoff=int(lease.boottime())+LIFE
    end=time.monotonic()+24

    def same():
        rt.require(rt.admission_ready() and time.monotonic()<end and lease.boottime()<cutoff-15 and
                   not rt.live(rt.UID) and not rt.live(rt.LEASE) and
                   _identity(rt,ecm.profile(),_driver(kind),_denials(rt,full=True),
                             _keys(rt),rt.snapshot())==scope)
    def ask(purpose,domains,**info):
        q=dict(scope=scope,deadline=cutoff,purpose='ax6-retire-'+purpose+'-1',
               challenge=os.urandom(32).hex(),roles=list(ROLES[domains:domains+2]),**info)
        body,sigs=deny.exchange(q,end)
        _check(rt,keys[domains:domains+2],body,sigs)
        return q,z.decode(body),body,sigs

    action='seal-all-ecm-until-reboot' if driver else 'preserve-denials'
    q,_,raw,_=ask('barrier',0,action=action)
    rt.require(raw==z.encode(dict(q,approved=True,isolated=True,assignment_locked=True)))
    with rt.lock('writer'):
        same()
    q,obj,raw,_=ask('inventory',2,conntrack='verify-exact-pairs-denied-original-endpoints-only-v2',
                    preflight='probe-before-seal-recheck-after-v3' if driver else 'software')
    generation=obj['firmware']
    flows=obj['flows']
    tracked=obj['tracked']
    rt.require(raw==z.encode(dict(q,firmware=generation,flows=flows,tracked=tracked,complete=True,
                                   barrier_held=True,roster_current=True)))
    rt.require((driver and z.hx(generation,64)) or
               (not driver and generation is None and flows==[]))
    ecm.inventory(flows)
    extra=conntrack.supplemental(flows,tracked,quarantined)
    # Remote inventory, every current driver tuple, translated reply,
    # CTA_ID and the protected journal must be verifiable before sealing.
    # Probe/GET never submits a destroy. Keep the long scans outside the
    # writer lock so an intervening stop or revocation can invalidate us.
    def inspect(preview):
        limit=min(end,time.monotonic()+1)
        state=None
        if driver:
            state=ecm.preflight(driver,flows,limit,preview=preview)
            done={serial for serial,(_,flags) in state['rows'].items() if flags==7}
            conntrack.validate(flows,done,limit)
        conntrack.validate(extra,set(),limit)
        return state
    status=inspect(True)
    with rt.lock('writer'):
        same()
        inventory=(_inventory(rt,driver,generation,flows,unstarted=status['expected']==-1)
                   if driver else None)
        if driver:
            ecm.seal(driver,status)
    if driver:
        # A successful preview authorizes nothing. Revalidate the sealed
        # state and the exact same inventory before the first submission.
        inspect(False)
        with rt.lock('writer'):
            same()
            rt.require(_inventory(rt,driver,generation,flows)==inventory)
        # Every operation here is monotone. An interrupt can leave some
        # acceleration entries retired, but it can never reopen traffic.
        ecm.retire(driver,flows,min(end,time.monotonic()+4))
    ledger=_settled(rt,kind,driver,flows)
    with rt.lock('writer'):
        same()
        rt.require(_settled(rt,kind,driver,flows)==ledger)
        conntrack.finish(flows+extra,quarantined,min(end,time.monotonic()+1),erase=True)
    proof=dict(firmware=generation,inventory=inventory,ledger=ledger,tracked_sha=rt.digest(z.encode(tracked)))
    for phase in ('residency','confirm'):
        with rt.lock('writer'):
            same()
            rt.require(_settled(rt,kind,driver,flows)==ledger)
            conntrack.finish(flows+extra,quarantined,min(end,time.monotonic()+1),erase=False)
        q,_,raw,signatures=ask(phase,2,**proof)
        rt.require(raw==z.encode(dict(q,**OBSERVED)))
        proof['first']=rt.digest(raw)
    with rt.lock('writer'):
        same()
        rt.require(_settled(rt,kind,driver,flows)==ledger)
        conntrack.finish(flows+extra,quarantined,min(end,time.monotonic()+1),erase=False)
        # Persist only the final independent attestation and its binding.
        z.write_file(rt.RUN/'retired',z.encode(dict(message=z.decode(raw),proof=z.decode(signatures),tracked=tracked)))
    deny.send(b'RETIREMENT_ATTESTED_CLOSED\n',end)


OBSERVED=dict(lease_barrier=True,roster_current=True,revocations_confirmed=True,
              assignment_locked=True,old_flows_blocked=True,new_flows_blocked=True,
              controls_live=True,conntrack_residual=0,hardware_residual=0,
              hardware_generation_unchanged=True,events_lost=0)


def capture(rt):
    """Verify evidence before enrollment. Bind the subsequent two approvals."""
    kind=ecm.profile()
    quarantined=set()
    pending=_denials(rt,full=True,addresses=quarantined)
    if not pending and kind=='software':
        return None
    keys=_keys(rt)
    driver=_driver(kind)
    scope=_identity(rt,kind,driver,pending,keys,rt.snapshot())
    blob=z.read_file(rt.RUN/'retired')
    payload=z.decode(blob)
    msg=payload['message']
    body=z.encode(msg)
    tracked=payload['tracked']
    rt.require(blob==z.encode(dict(message=msg,proof=payload['proof'],tracked=tracked)))
    _check(rt,keys[2:],body,z.encode(payload['proof']))
    until=msg['deadline']
    rt.require(type(until) is int and lease.boottime()+5<until<=int(lease.boottime())+LIFE and
               z.hx(msg['challenge'],64) and z.hx(msg['first'],64))
    flows=[]
    inventory=None
    generation=msg['firmware']
    if driver:
        rt.require(z.hx(generation,64))
        flows=z.decode(z.read_file(rt.RUN/'nss.inventory'))['flows']
        ecm.inventory(flows)
        inventory=_inventory(rt,driver,generation,flows)
    else:
        rt.require(generation is None)
    extra=conntrack.supplemental(flows,tracked,quarantined)
    conntrack.finish(flows+extra,quarantined,time.monotonic()+1,erase=False)
    ledger=_settled(rt,kind,driver,flows)
    rt.require(body==z.encode(dict(scope=scope,challenge=msg['challenge'],roles=list(ROLES[2:]),
               deadline=until,purpose='ax6-retire-confirm-1',firmware=generation,inventory=inventory,
               ledger=ledger,tracked_sha=rt.digest(z.encode(tracked)),first=msg['first'],**OBSERVED)))
    return dict(receipt=rt.digest(blob),deadline=until,profile=kind,pending=pending,
                inventory=inventory,ledger=ledger,keys=scope['signers'])


def recheck(rt,ticket,*,view=None):
    # The monitor consumed the request epoch. It separately checks ownership
    # of the replacement epoch. Never rebase to a newer receipt mid-lease.
    kind=ecm.profile()
    pending=_denials(rt,full=False,view=view)
    if ticket is None:
        return kind=='software' and pending is None
    if not (lease.boottime()<ticket['deadline'] and kind==ticket['profile']
            and pending==ticket['pending'] and [rt.digest(b) for b in _keys(rt)]==ticket['keys']
            and rt.digest(z.read_file(rt.RUN/'retired'))==ticket['receipt']):
        return False
    if kind=='nss':
        return (rt.digest(ecm.status())==ticket['ledger'] and
                rt.digest(z.read_file(rt.RUN/'nss.inventory'))==ticket['inventory'])
    return True
