# SPDX-License-Identifier: GPL-2.0-only
"""Optimize pure membership changes in previously approved compiler output.

Keep authorization on the original full batch. Apply and read back under the
same exclusive policy transaction. Never use a delta to repair unknown state.
"""
import re

_ELEMENT=re.compile(rb' set ([sd][46]_(?:work|guest|remote|iot|service)) \{ type ([^;\n]+); elements = \{ ([^{};\n]+) \}; \}')


def narrow(previous, approved):
    """Pure optimization. Inputs must be trusted deterministic compiler outputs."""
    if type(previous) is not bytes or type(approved) is not bytes:
        raise TypeError('batch')
    a,b=previous.splitlines(),approved.splitlines()
    if not a or len(a)!=len(b) or not a[0].startswith(b'# AX6NET1 version ') or not b[0].startswith(b'# AX6NET1 version '):
        return approved
    output=[]
    for old,new in zip(a[1:],b[1:]):
        if old==new:
            continue
        x,y=_ELEMENT.fullmatch(old),_ELEMENT.fullmatch(new)
        if not x or not y or x.groups()[:2]!=y.groups()[:2]:
            return approved
        old_set=set(x[3].split(b', '))
        new_set=set(y[3].split(b', '))
        # All changes must be removals. Never grant or reorder with this path.
        if not new_set < old_set:
            return approved
        removed=b', '.join(sorted(old_set-new_set))
        output.append(b'delete element inet ax6_guard_net '+x[1]+b' { '+removed+b' }\n')
    if not output or len(output)%4:
        return approved
    return b''.join(output)


def reconcile(before, approved, matches, apply):
    """Callbacks operate only in the authorized namespace under the owner lock."""
    if matches(before) is not True:
        return False
    request=narrow(before,approved)
    if apply(request) is not True:
        return False
    return matches(approved) is True


def guard_snapshot(ruleset):
    """Keep both dedicated tables in rule order from one nft JSON dump.

    Ignore only runtime counters/handles, never verdicts, priorities, timeouts,
    or element contents. Includes declarations, chains, rules and named sets.
    """
    wanted={('inet','ax6_guard_net'),('bridge','ax6_guard_l2')}
    tables={key:[] for key in wanted}

    def normalized(obj,parent=None):
        if type(obj) is dict:
            return {k:normalized(v,k) for k,v in obj.items()
                    if not (type(v) is int and (k=='handle' or (parent=='counter' and k in ('packets','bytes'))))}
        if type(obj) is list:return [normalized(v) for v in obj]
        return obj

    for row in ruleset['nftables']:
        if len(row)!=1:
            raise ValueError('invalid ruleset')
        kind,body=next(iter(row.items()))
        if kind=='metainfo':continue
        key=(body.get('family'),body.get('name' if kind=='table' else 'table'))
        if key in wanted:
            if kind not in ('table','chain','counter','rule','set'):
                raise ValueError('unsupported object')
            tables[key].append(normalized(row))
    for rows in tables.values():
        if not rows or 'table' not in rows[0] or not any('rule' in r for r in rows):
            raise ValueError('missing table')
    return tables
