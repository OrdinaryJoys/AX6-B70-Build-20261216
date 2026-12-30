# SPDX-License-Identifier: GPL-2.0-only
"""Off-router, read-only ZeroTier 1.16.2 controller snapshot reducer.

Call under an independently held network and assignment interlock. The site
provides authenticated, fixed-scope GET functions and its own durable history.
This helper cannot connect, issue a proof, grant, revoke, or release isolation.
A signer must still review the entire snapshot, never just an address list.
"""
import hashlib
import ipaddress
import re
from retire import zt_dynamic as z


def collect(network, principals, gateway, withdrawn, history, previous, *, index, member):
    """Read every pinned member between two complete controller revision maps.

    history contains all historical *and planned* addresses, including any
    addresses acquired while the reader was down. Missing coverage is a hard
    failure. previous is the last accepted signed roster, or [] at bootstrap.
    """
    z.require(z.hx(network,16) and type(principals) is tuple and
              1<=len(principals)<=128,'scope')
    pins={}
    for item in principals:
        z.require(type(item) is z.Principal and z.hx(item.node,10)
                  and z.hx(item.fingerprint,64),'identity')
        pins[item.node]=item.fingerprint
    z.require(len(principals)==len(pins)==len(set(pins.values())) and gateway in pins,'pins')
    z.require(type(withdrawn) is frozenset and withdrawn<=pins.keys()
              and type(history) is dict and history.keys()==pins.keys(),'coverage')
    z.require(type(previous) is list and (not previous or
              [(r['node'],r['fingerprint']) for r in previous]==sorted(pins.items())),'previous')
    def revisions():
        response=index(network)
        z.require(type(response) is dict and response.keys()==pins.keys() and
                  all(z.positive(v) for v in response.values()),'partial or stale controller index')
        return dict(response)
    start=revisions()
    rows=[]
    addresses={4:set(),6:set()}
    for pos,(node,fp) in enumerate(sorted(pins.items())):
        doc=member(network,node)
        z.require(type(doc) is dict and doc['nwid']==network and doc['id']==doc['address']==node
                  and doc['revision']==start[node],'controller identity or revision')
        identity=doc['identity']
        z.require(type(identity) is str and re.fullmatch(node+':[0-9]+:[0-9a-f]{128}',identity)
                  and hashlib.sha256(identity.encode('ascii')).hexdigest()==fp,'public pin')
        c={k:doc[k] for k in ('revision','authorized','lastAuthorizedTime','lastDeauthorizedTime')}
        c['gateway']=node==gateway
        row=dict(node=node,fingerprint=fp,controller=c,denied=node in withdrawn or c['authorized'] is False)
        z._controller(row)
        current=doc['ipAssignments']
        known=history[node]
        z.require(type(current) is list and len(current)<=512 and
                  type(known) is frozenset and len(known)<=512 and
                  all(type(ip) is str and len(ip)<=45 for ip in [*current,*known])
                  and len(current)==len(set(current)) and set(current)<=known,'assignment coverage')
        for family in (4,6):
            key=str(family)
            active=sorted(v for v in current if ipaddress.ip_address(v).version==family)
            inventory=sorted(v for v in known if ipaddress.ip_address(v).version==family)
            z.require(z._addresses(inventory,family) and z._addresses(active,family)<=set(inventory),
                      'incomplete family or alias')
            addresses[family].update(inventory)
            z.require(len(addresses[family])<=256,'inventory limit')
            row['v'+key]=active
            row['history'+key]=inventory
        if previous:
            z.advance(previous[pos],row)
        rows.append(row)
    z.require(start==revisions() and len(z.encode(rows))<=65000,'source changed or too large')
    return rows


def continuity(challenge, approved, owner, members, *, locked, observe):
    """Prepare unsigned bytes for one independent review, never a grant.

    Supply the exact already-approved request bytes, owner from an authenticated
    local reader, and the accepted off-box roster. Both reviewers independently
    require a fresh collect() under the same external assignment interlock.
    A mismatch requires immediate revocation. Do not sign or retry that lease.
    """
    z.require(type(challenge) is bytes and len(challenge)<=2048 and
              type(approved) is bytes and len(approved)<=4096 and
              type(members) is list and 1<=len(members)<=128 and z.hx(owner,64),'context')
    request=z.decode(approved)
    c=z.decode(challenge)
    sha=lambda raw:hashlib.sha256(raw).hexdigest()
    z.require(z.encode(request)+b'\n'==approved and request['schema']=='AX6-LEASE-4'
              and z.hx(request['epoch'],64) and owner!=request['epoch'],'prior authorization')
    ticket=request['retirement']
    z.require(z.hx(ticket['receipt'],64) and z.hx(ticket['pending'],64)
              and z.hx(c['challenge'],64) and z.positive(c['issued_ms'])
              and z.positive(c['until_ms']) and c['until_ms']==c['issued_ms']+8500
              and z.positive(request['deadline']) and ticket['deadline']==request['deadline']
              and c['issued_ms']+4500<1000*request['deadline'],'authorization cutoff')
    roster=z.encode(members)
    z.gateway(members)
    expected=dict(purpose='ax6-roster-watch-1',owner=owner,request=sha(approved),
                  receipt=ticket['receipt'],pending=ticket['pending'],members=sha(roster),
                  challenge=c['challenge'],issued_ms=c['issued_ms'],until_ms=c['until_ms'])
    z.require(z.encode(expected)==challenge and locked() is True,'wrong lease or missing interlock')
    current=observe()
    z.require(type(current) is list and z.encode(current)==roster and
              locked() is True,'controller change or lost coverage')
    z.gateway(current)
    return z.encode(dict(expected,unchanged=True,complete=True,assignment_locked=True))
