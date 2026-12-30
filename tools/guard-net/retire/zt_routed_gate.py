# SPDX-License-Identifier: GPL-2.0-only
"""Additive, endpoint and routed isolation. Supply trusted single-writer namespace adapters.

No grant or remove operation exists. Missing, stale or unverifiable evidence
must keep authorization on hold. Retry requires a separately verified owner.
"""
import ipaddress
import json
import re

TABLE='ax6_member_hold'


def batch(device,v4,v6):
    if type(device) is not str or not re.fullmatch('zt[a-z0-9]{1,13}',device):
        raise ValueError('device')
    for n,addr in ((4,v4),(6,v6)):
        if type(addr) is not str or '%' in addr:
            raise ValueError('IP')
        value=ipaddress.ip_address(addr)
        if (value.version!=n or str(value)!=addr or value.is_multicast or
                value.is_unspecified or value.is_loopback or value.is_link_local):
            raise ValueError('unsupported binding')
    lines=[f'create table inet {TABLE}']
    for hook,iface,field in [('input','iifname','saddr'),('output','oifname','daddr')]:
        lines.append(f'add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -310; policy accept; }}')
        for proto,ip in [('ip',v4),('ip6',v6)]:
            lines.append(f'add rule inet {TABLE} {hook} {iface} "{device}" {proto} {field} {ip} counter drop')
    lines.append(f'add chain inet {TABLE} forward {{ type filter hook forward priority -310; policy accept; }}')
    for iface,field in [('iifname','saddr'),('oifname','daddr')]:
        for proto,ip in [('ip',v4),('ip6',v6)]:
            lines.append(f'add rule inet {TABLE} forward {iface} "{device}" {proto} {field} {ip} counter drop')
    return ('\n'.join(lines)+'\n').encode('ascii')


def normalize(blob):
    if type(blob) is not bytes or not 0<len(blob)<=65536:
        raise ValueError('missing dump')
    rows=[]
    counts=[]
    for row in json.loads(blob)['nftables']:
        (kind,obj),=row.items()
        if kind=='metainfo':
            continue
        if (kind not in ('table','chain','rule') or obj.get('family')!='inet' or
                obj.get('name' if kind=='table' else 'table')!=TABLE):
            raise ValueError('foreign object')
        if type(obj.get('handle')) is int:
            del obj['handle']
        if kind=='rule':
            last=obj['expr'][-2:]
            if last[-1]!={'drop':None}:
                raise ValueError('not a drop')
            counter=last[0]['counter']
            if set(counter)!={'packets','bytes'} or any(type(n) is not int or n<0 for n in counter.values()):
                raise ValueError('counter')
            counts.append(counter['packets'])
            counter.clear()
        rows.append(row)
    if len(rows)!=12 or len(counts)!=8:
        raise ValueError('partial dump')
    return rows,counts


def observe(read,expected):
    rows,counts=normalize(read())
    if rows!=expected:
        raise ValueError('unconfirmed hold')
    return counts


def install(device,v4,v6,compile_reference,apply,read):
    """Return the independently compiled expectation only on full readback."""
    plan=batch(device,v4,v6)
    expected,_=normalize(compile_reference(plan))
    if apply(plan) is not True:
        raise ValueError('unconfirmed commit')
    observe(read,expected)
    return expected


def confirm(read,expected,revoked):
    """Report the joint control-plane result. No data-plane release follows."""
    try:
        observe(read,expected)
        if revoked() is not True:
            return False
        observe(read,expected)
        return True
    except Exception:
        return False
