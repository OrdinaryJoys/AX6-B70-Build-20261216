# SPDX-License-Identifier: GPL-2.0-only
"""Bind a service to its one permitted AX6NET1 ingress shape at enrollment.

A coherence check, not a replacement for the signatures on the entire
ruleset. Never learn a policy, authorize a peer or write any netlink state.
Only called on complete dumps. Renewal compares their full signed digests.
"""
import ipaddress
import re

TABLE='ax6_guard_net'


def require(ok):
    if not ok:
        raise RuntimeError('service and forwarding policy disagree')


def match(left,right,op='=='):
    return {'match':dict(op=op,left=left,right=right)}


def payload(proto,field):
    return {'payload':dict(protocol=proto,field=field)}


def meta(key):
    return {'meta':{'key':key}}


def ct(key,value,op='==',**kw):
    return match({'ct':dict(key=key,**kw)},value,op)


def addr(v,af):
    require(type(v) is str and '%' not in v and len(v)<=45)
    a=ipaddress.ip_address(v)
    require(str(a)==v and a.version==af and not
            (a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local
             or a.is_reserved or getattr(a,'ipv4_mapped',None)))
    return v


_SERVICE='ax6_service_lease'
_OWNER='ax6_uid_guard'


def _expect_barriers(actual,wan):
    """Verify both ordered rule sets at enrollment and service checks.

    Values are the canonical nft JSON after the common normalizer has removed
    handles, packet/byte counts and checked both timeout elements. The WAN
    comes from the separately verified IPv4 and IPv6 proxy egress. Do not
    infer this name from the lease itself or accept a similarly named table.
    """
    wanted={_SERVICE:[],_OWNER:[]}

    def add(group,kind,**fields):
        if kind!='table':
            fields['table']=group
        wanted[group].append({kind:dict(family='inet',**fields)})

    def chain(name,which,hook,priority):
        add(name,'chain',name=which,type='filter',hook=hook,prio=priority,policy='accept')

    def rule(name,which,*terms):
        add(name,'rule',chain=which,expr=list(terms))

    def timer(name):
        add(name,'set',name='alive',type='inet_proto',flags=['timeout'],timeout=3)

    done={'return':None}
    deny={'drop':None}
    alive=match(meta('l4proto'),'@alive')
    proxy=match(meta('skuid'),51951)
    add(_OWNER,'table',name=_OWNER)
    chain(_OWNER,'proxy','output',-17)
    timer(_OWNER)
    rule(_OWNER,'proxy',match(meta('oifname'),'lo'),done)
    rule(_OWNER,'proxy',proxy,alive,done)
    rule(_OWNER,'proxy',proxy,deny)

    add(_SERVICE,'table',name=_SERVICE)
    for which,hook in (('incoming','input'),('routed','forward'),('outgoing','output')):
        chain(_SERVICE,which,hook,-16)
    add(_SERVICE,'counter',name='stopped')
    timer(_SERVICE)
    tcpudp=match(meta('l4proto'),{'set':['tcp','udp']})
    blocked=({'counter':'stopped'},deny)
    ports={'set':[53,7890,7892]}
    incoming=match(meta('iifname'),wan)
    outgoing=match(meta('oifname'),wan)
    rule(_SERVICE,'incoming',match(meta('iifname'),'lo'),done)
    rule(_SERVICE,'incoming',alive,done)
    rule(_SERVICE,'incoming',tcpudp,match(payload('th','dport'),ports),*blocked)
    rule(_SERVICE,'incoming',incoming,match(payload('udp','sport'),67),match(payload('udp','dport'),68),done)
    rule(_SERVICE,'incoming',incoming,match(payload('udp','sport'),547),match(payload('udp','dport'),546),done)
    rule(_SERVICE,'incoming',incoming,match(payload('udp','sport'),123),
         ct('direction','reply'),ct('state','established','in'),done)
    rule(_SERVICE,'incoming',incoming,match(payload('udp','sport'),9993),match(payload('udp','dport'),9993),done)
    rule(_SERVICE,'incoming',incoming,match(payload('tcp','sport'),853),
         ct('direction','reply'),ct('state','established','in'),done)
    rule(_SERVICE,'incoming',incoming,tcpudp,*blocked)
    rule(_SERVICE,'routed',alive,done)
    rule(_SERVICE,'routed',incoming,tcpudp,*blocked)
    rule(_SERVICE,'routed',outgoing,tcpudp,*blocked)
    rule(_SERVICE,'outgoing',match(meta('oifname'),'lo'),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),0),
         match(payload('udp','sport'),68),match(payload('udp','dport'),67),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),0),
         match(payload('udp','sport'),546),match(payload('udp','dport'),547),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),0),
         match(payload('udp','dport'),123),ct('direction','original'),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),123),
         match(payload('udp','dport'),123),ct('direction','original'),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),0),
         match(payload('udp','sport'),9993),match(payload('udp','dport'),9993),done)
    rule(_SERVICE,'outgoing',outgoing,match(meta('skuid'),51952),
         match(payload('tcp','dport'),853),ct('direction','original'),done)
    rule(_SERVICE,'outgoing',alive,done)
    rule(_SERVICE,'outgoing',tcpudp,match(payload('th','sport'),ports),*blocked)
    rule(_SERVICE,'outgoing',outgoing,tcpudp,*blocked)
    # Canonical encoding distinguishes booleans and floats from integers.
    import json
    require(json.dumps(actual,sort_keys=True)==json.dumps(wanted,sort_keys=True))


def coherent(rows,mode):
    require(mode in ('proxy','redirect'))
    redirect=mode=='redirect'
    barriers={_OWNER:[],_SERVICE:[]}
    chains={}
    sets={}
    rules={}
    for row in rows:
        (kind,v),=row.items()
        group=v.get('name') if kind=='table' else v.get('table')
        if group in barriers:
            require(len(barriers[group])<40)
            barriers[group].append(row)
            continue
        if v.get('family')=='inet' and v.get('table')=='fw4':
            # The service does not own broad fw4 chains in either profile.
            if kind=='chain':
                require(not v['name'].lower().startswith('openclash'))
            elif kind=='rule':
                for t in v['expr']:
                    require('tproxy' not in t and
                            not (t.get('redirect') or {}).get('port') in (7890,7892))
        if (v.get('family'),v.get('table'))!=('inet',TABLE):
            continue
        if kind in ('chain','set'):
            d=chains if kind=='chain' else sets
            require(v['name'] not in d)
            d[v['name']]=v
        if kind=='rule':
            expr=v['expr']
            require(not any('tproxy' in t or ('redirect' in t and v['chain']!='intercept') for t in expr))
            rules.setdefault(v['chain'],[]).append(expr)
    def chain(name,typ,hook,prio,policy):
        require(chains[name]==dict(family='inet',table=TABLE,name=name,
                type=typ,hook=hook,prio=prio,policy=policy))
    def members(name,typ):
        obj=sets[name]
        elems=obj['elem']
        require(obj==dict(family='inet',table=TABLE,name=name,type=typ,elem=elems)
                and type(elems) is list and 1<=len(elems)<=128
                and all(type(item) is dict and set(item)=={'concat'} and len(item['concat'])==len(typ) for item in elems))
        return [item['concat'] for item in elems]
    def valid_iface(dev):
        return (type(dev) is str and dev!='lo' and not dev.endswith('.') and '..' not in dev
                and bool(re.fullmatch('[a-z][a-z0-9_.-]{0,14}',dev)))
    chain('incoming','filter','input',-15,'drop')
    chain('egress','filter','output',-15,'drop')
    require(('intercept' in chains)==redirect and ('work_ports' in sets)!=redirect)
    if redirect:
        chain('intercept','nat','prerouting',-105,'accept')
        require(len(rules['intercept'])==2)
    else:
        ports=sets['work_ports']
        require(ports==dict(family='inet',table=TABLE,name='work_ports',
                type=['inet_proto','inet_service'],flags=['constant'],elem=ports['elem']))
        require(len(ports['elem'])==3 and all(set(t)=={'concat'} for t in ports['elem'])
                and sorted(t['concat'] for t in ports['elem'])==[['tcp',53],['tcp',7890],['udp',53]])
    original=ct('direction','original')
    reply=[ct('direction','reply'),ct('state','established','in')]
    accept={'accept':None}
    relay=match(meta('skuid'),51951)
    out=[e for e in rules['egress'] if relay in e]
    require(len(out)>=2)
    seen=set()
    matched_out=0
    for af,proto in ((4,'ip'),(6,'ip6')):
        key='ipv%d_addr'%af
        src,dst='s%d_work'%af,'d%d_work'%af
        src_items=members(src,['ifname','ether_addr',key])
        dst_items=members(dst,['ifname',key])
        require([[d,ip] for d,_,ip in src_items]==dst_items)
        af_out=[x for x in out if len(x)==6 and
                x[1].get('match',{}).get('left')==payload(proto,'daddr')]
        require(len(af_out)>=1)
        e=af_out[0]
        wan=e[0]['match']['right']
        remote=addr(e[1]['match']['right'],af)
        require(valid_iface(wan))
        identities=[]
        for dev,mac,local in src_items:
            addr(local,af)
            require(valid_iface(dev) and wan!=dev and local!=remote and
                    re.fullmatch('[a-f0-9]{2}(:[a-f0-9]{2}){5}',mac)
                    and not int(mac[:2],16)&1 and mac!='00:00:00:00:00:00')
            identities.append((dev,mac))
        seen.add((wan,tuple(identities)))
        source=match({'concat':[meta('iifname'),payload('ether','saddr'),payload(proto,'saddr')]},'@'+src)
        target=match({'concat':[meta('oifname'),payload(proto,'daddr')]},'@'+dst)
        peer=match(payload(proto,'daddr'),remote)
        dest=match(payload('tcp','dport'),443)
        require(e==[match(meta('oifname'),wan),peer,relay,original,dest,accept])
        # P0-4: validate optional E <4|6> proxy <tcp|udp> <ip> <port> multi-egress rules.
        for extra in af_out[1:]:
            extra_ip=addr(extra[1]['match']['right'],af)
            dport_m=extra[4].get('match',{})
            l4_left=dport_m.get('left')
            l4_port=dport_m.get('right')
            require(l4_left in (payload('tcp','dport'),payload('udp','dport'))
                    and type(l4_port) is int and 1<=l4_port<=65535
                    and extra==[match(meta('oifname'),wan),match(payload(proto,'daddr'),extra_ip),
                                relay,original,match(l4_left,l4_port),accept])
        matched_out+=len(af_out)
        if redirect:
            require(rules['intercept'].count([source,peer,dest,original,{'redirect':{'port':7892}}])==1)
            origin=[ct('status','dnat','in'),ct(proto+' daddr',remote,dir='original'),
                    ct('proto-dst',443,dir='original')]
            rx=[source,*origin,original,match(payload('tcp','dport'),7892),accept]
            tx=[target,*origin,*reply,match(payload('tcp','sport'),7892),accept]
        else:
            def port(field):
                return match({'concat':[meta('l4proto'),payload('th',field)]},'@work_ports')
            rx=[port('dport'),original,source,accept]
            tx=[port('sport'),*reply,target,accept]
        require(rules['incoming'].count(rx)==rules['egress'].count(tx)==1)
    require(matched_out==len(out) and len(seen)==1)
    _expect_barriers(barriers,next(iter(seen))[0])
