# SPDX-License-Identifier: GPL-2.0-only
"""Root-only local supervisor. Never install access rules from an event.
A detached approval binds a preinstalled, independently checked policy to a
single set of processes. There is deliberately no network-facing management API.
"""
import dataclasses
import fcntl
# Target CPython ships the standard SHA-2 backend. Avoid loading a
# second general-purpose crypto provider into the resident monitor.
try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

HOME = Path('/usr/lib/ax6-guard')
sys.path[:0] = [str(HOME), str(HOME / 'procd')]
import lease
import observe
import verify_approval

RUN = Path('/tmp/ax6-guard-v2')
TRUST = Path('/etc/ax6-guard-v2')
NFT = '/usr/sbin/nft'
EVENTS = ('boot','fw4','openclash','watchdog','subscription','dns','stop','revoke')
# Always deny unapproved proxy sockets. No changes to ordinary clients, DHCP,
# router administration or unrelated UIDs on an unprovisioned installation.
FENCE = b'''destroy table inet ax6_uid_guard
table inet ax6_uid_guard {
 set alive { type inet_proto; flags timeout; timeout 3s; }
 chain proxy {
  type filter hook output priority -17; policy accept;
  oifname "lo" return
  meta skuid 51951 meta l4proto @alive return
  meta skuid 51951 drop
 }
}
'''
LEASE = 'ax6_service_lease'
UID = 'ax6_uid_guard'
EFFECTIVE = Path('/tmp/ax6-openclash-effective.state')
CONFIG = Path('/tmp/ax6-openclash/config.yaml')
PROFILE_CONF = Path('/etc/ax6-profile.conf')
PROFILE_P_NET = Path('/usr/sbin/ax6-profile-p-net')


def ax6_profile(conf=None):
    """Fail-closed deployment profile reader: returns 'P' only on explicit,
    root-owned, non-symlink AX6_PROFILE=P; defaults to 'Z' (zero-trust)."""
    path = PROFILE_CONF if conf is None else Path(conf)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return 'Z'
    try:
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(fd)
            if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                    and st.st_uid == 0 and not (st.st_mode & 0o022)
                    and 0 < st.st_size <= 4096):
                return 'Z'
            raw = f.read(4097)
    except OSError:
        return 'Z'
    val = 'Z'
    for line in raw.decode('ascii', 'ignore').splitlines():
        if line == 'AX6_PROFILE=P':
            val = 'P'
        elif line == 'AX6_PROFILE=Z':
            val = 'Z'
    return val


def _profile_p_net(action):
    if PROFILE_P_NET.is_file() and not PROFILE_P_NET.is_symlink() and os.access(PROFILE_P_NET, os.X_OK):
        run(str(PROFILE_P_NET), action, timeout=3.0)


def require(ok):
    if not ok:
        raise RuntimeError('unconfirmed')


def digest(data):
    return sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n').encode()


def run(*argv, body=b'', timeout=1.5, pass_fds=()):
    return subprocess.run(argv,input=body,pass_fds=pass_fds,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          check=True,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}).stdout


def read(path, limit=8192):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_uid
                and not st.st_mode & 0o022 and 0<st.st_size<=limit)
        data=f.read(limit+1)
        require(len(data)==st.st_size)
        return data


def check_dir(path):
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o077)


@contextmanager
def lock(name):
    RUN.mkdir(mode=0o700,exist_ok=True)
    check_dir(RUN)
    fd=os.open(RUN/name,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_uid and not st.st_mode & 0o077)
        end=lease.boottime()+5
        while True:
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(lease.boottime()<end)
                time.sleep(.01)
        yield
    finally:
        os.close(fd)


def epoch():
    value=read(RUN/'epoch',64).decode('ascii')
    require(re.fullmatch('[0-9a-f]{64}',value))
    return value


def invalidate():
    # Revoke the old identity even if a subsequent allocation fails. If
    # unlink fails, also try truncation before giving up on this writer.
    old=RUN/'epoch'
    try:
        old.unlink(missing_ok=True)
    except OSError:
        fd=os.open(old,os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW)
        os.close(fd)
        raise
    p=RUN/('new.'+os.urandom(12).hex())
    with p.open('xb') as f:
        f.write(os.urandom(32).hex().encode())
    os.replace(p,RUN/'epoch')


def tables():
    return {(t['table']['family'], t['table']['name'])
            for t in json.loads(run(NFT,'-j','list','tables'))['nftables'] if 'table' in t}


def live(name):
    rows=json.loads(run(NFT,'-j','list','set','inet',name,'alive'))['nftables']
    s,=[v['set'] for v in rows if 'set' in v]
    return lease_values(s)


def lease_values(s):
    require(s['type']=='inet_proto' and s['flags']==['timeout'] and s['timeout']==3)
    return [(v['elem']['val'],v['elem']['expires']) for v in s.get('elem',[])]


def granted(name):
    return both(live(name))


def both(values):
    return (len(values)==2 and {n for n,_ in values}=={'tcp','udp'} and
            all(type(v) is int and 0<v<=3 for _,v in values))


def close():
    # P0-5: Under explicit Profile P (Home Autonomous Mode), never install
    # ax6_uid_guard FENCE that blackholes UID 51951 (ax6proxy); clear any
    # residual Profile Z barrier tables cleanly.
    if ax6_profile() == 'P':
        run(NFT, '-f', '-', body=b'destroy table inet ax6_uid_guard\ndestroy table inet ax6_service_lease\n')
        return
    # Both barriers change in one kernel transaction. A missing policy cannot
    # authorize a lease. The separate UID barrier also covers first boot.
    try:
        active=('inet',LEASE) in tables()
        run(NFT,'-f','-',body=FENCE+(lease.CLOSE if active else b''))
        require(not live(UID) and (not active or not live(LEASE)))
    except Exception:
        # Preserve the proxy barrier even if the service table was damaged.
        try:
            run(NFT,'-f','-',body=FENCE)
        finally:
            if ('inet',LEASE) in tables():
                run(NFT,'-f','-',body=lease.CLOSE)
        raise


def event(name):
    require(name in EVENTS)
    with lock('writer'):
        try:
            invalidate()
        finally:
            close()


def service(name):
    obj=json.loads(run('/bin/ubus','-t','1','call','service','list',
                       json.dumps({'name':name})))
    entries=obj[name]['instances']
    require(list(entries)==[name])
    return entries[name]


def snapshot():
    return rule_image()[0]


def rule_image(active=None,*,mode=None,renewals=None,mirror=None):
    # Only explicitly volatile fields are ignored. Keep rule order, match
    # expressions, ordinary set elements and every forwarding/bridge rule.
    active_view=active is True and mode is None and renewals is not None
    if active_view and mirror is not None:
        result=mirror.verify()
        if result is not None:
            return result,True
    raw=run(NFT,'-j','list','ruleset')
    if active_view:
        result=renewals.verify(raw)
        if result is not None:
            return result,True
    # Large CLI readbacks retain at most one batch of decoded rows. Keep
    # the previous reader for smaller, unsupported or fallback layouts.
    from nft_view import records, fingerprint
    bounded=(len(raw)>=96*1024 and (not active_view or mirror is not None and not mirror.retired)
             and raw.startswith(b'{"nftables": [') and raw.endswith(b']}\n'))
    ranges=None
    if bounded:
        layout=None
        if active_view and not renewals.tried and raw.isascii():
            ranges=[]
        rows=records(raw,ranges)
    else:
        data=json.loads(raw)
        layout=renewals.layout(raw,data,LEASE,UID) if active_view else None
        rows=data['nftables']
    def remove_number(obj,key):
        if key in obj:
            value=obj.pop(key)
            require(type(value) is int and 0<=value<=0xffffffffffffffff)
    static=True
    names=set()
    leases=set()
    def cleaned():
        nonlocal static
        for row in rows:
            (kind,v),=row.items()
            if kind=='metainfo':
                continue
            if kind=='table':
                names.add((v['family'],v['name']))
            require(kind!='flowtable')
            remove_number(v,'handle')
            if kind=='counter':
                remove_number(v,'bytes')
                remove_number(v,'packets')
            if kind=='rule':
                for term in v['expr']:
                    if isinstance(term.get('counter'),dict):
                        remove_number(term['counter'],'bytes')
                        remove_number(term['counter'],'packets')
            if (kind=='set' and v['family']=='inet' and v['table'] in (LEASE,UID)
                    and v['name']=='alive'):
                # Validate both barriers in the very same complete dump as the
                # policy. In particular, an expiry is not hidden by normalizing
                # counters or by ignoring the service timer in the static hash.
                require(v['table'] not in leases)
                leases.add(v['table'])
                entries=lease_values(v)
                if active is not None:
                    require(both(entries) if active else not entries)
                v.pop('elem',None)
            elif (kind not in ('table','chain','set','counter','rule')
                  or kind=='table' and ('flags' in v or 'owner' in v)
                  or kind=='chain' and any(k in v for k in ('dev','device','devices','flags'))
                  or kind=='set' and ('timeout' in v or 'gc-interval' in v or
                      set(v.get('flags',[]))-{'constant','interval'})
                  or kind=='rule' and any('set' in t or 'meter' in t or 'quota' in t for t in v['expr'])):
                static=False
            yield row
    result=fingerprint(cleaned(),mode)
    require({('inet','fw4'),('inet','ax6_guard_net'),('bridge','ax6_guard_l2'),
             ('inet',LEASE),('inet',UID)} <= names)
    require(leases=={LEASE,UID})
    if static and ranges is not None:
        layout=renewals.layout(raw,ranges,LEASE,UID)
    if static and layout is not None:
        renewals.reference=(result,*layout)
    if static and active_view and mirror is not None:
        # Both readers run inside the generation check. Only a static
        # post-grant snapshot may prime the transcript. Initial requests,
        # authorization, closed checks and recovery always use the CLI.
        mirror.bind(result)
    return result,static


def software_only():
    from retire import ecm
    return ecm.profile()=='software'


def dns_sockets():
    pid=service('ax6-guard-resolver')['pid']
    return all(observe.listener(pid,1053,51952,proto,family=af)
               for proto in ('tcp','udp') for af in (4,6))


def group():
    # Only the three requested names, one connection per observation round.
    # Never reuse a sample between the first and last readbacks.
    import service_batch
    raw=run('/usr/bin/ucode','-e',service_batch.SINGLE)
    require(0<len(raw)<=2048)
    return json.loads(raw)


INCLUDE=Path('/var/etc/openclash.include')
PROXY_HOOK=b'exec /usr/sbin/ax6-guard-v2 proxy-reload\n'


def registered():
    entries=run('uci','-q','show','firewall.openclash').decode().splitlines()
    expected={'firewall.openclash=include',"firewall.openclash.type='script'",
              "firewall.openclash.path='/var/etc/openclash.include'"}
    require(set(entries)==expected and len(entries)==3)


def register_proxy():
    # Guard owns any redirect in an independent table. Publish the mandatory
    # include before submitting a core to procd. Never commit other UCI edits.
    import tempfile
    with lock('writer'):
        try:
            invalidate()
        finally:
            close()
        INCLUDE.parent.mkdir(mode=0o755,exist_ok=True)
        st=INCLUDE.parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022)
        for path in (INCLUDE,INCLUDE.parent):
            require(not path.is_symlink())
        require(not run('uci','-q','changes','firewall').strip())
        before=run('uci','-q','show','firewall')
        if not any(v.startswith(b'firewall.openclash=') for v in before.splitlines()):
            require(str(INCLUDE).encode() not in before)
            with tempfile.TemporaryDirectory(dir=RUN) as tmp:
                # -P suppresses commit with a zero return code in the locked CLI.
                prefix=('uci','-t',tmp,'-q')
                for setting in ('firewall.openclash=include','firewall.openclash.type=script',
                                'firewall.openclash.path='+str(INCLUDE)):
                    run(*prefix,'set',setting)
                require(not run('uci','-q','changes','firewall').strip())
                require(run('uci','-q','show','firewall')==before)
                run(*prefix,'commit','firewall',timeout=2)
        registered()
        with tempfile.NamedTemporaryFile(dir=INCLUDE.parent,delete=False) as f:
            temp=Path(f.name)
            f.write(PROXY_HOOK)
        try:
            os.replace(temp,INCLUDE)
        finally:
            temp.unlink(missing_ok=True)
        require(read(INCLUDE)==PROXY_HOOK)


def proxy_check_p(expected_tag=None):
    """Profile P (Home Autonomous Mode) readiness & nftables sync check."""
    require(ax6_profile() == 'P')
    row = service('openclash')
    tag = row['env']['AX6_CORE_TX']
    require(re.fullmatch('[a-f0-9-]{36}', tag))
    if expected_tag is not None:
        require(tag == expected_tag)
    mode = row['env']['AX6_GUARD_MODE']
    require(mode in ('proxy', 'redirect', 'autonomous') and
            run('uci', '-q', 'get', 'openclash.config.ax6_guard_mode').strip() == mode.encode())
    pid = observe._process(row, 'AX6_CORE_TX', tag, Path('/etc/openclash/core/clash_meta'),
                           mode=mode, uid=51951)
    receipt = observe._applied(EFFECTIVE, tag, profile='P')
    if mode == 'autonomous':
        require(observe.proxy_socket(pid, 7890, 51951) and observe.proxy_socket(pid, 7892, 51951))
    else:
        require(observe.proxy_socket(pid, 7890 if mode == 'proxy' else 7892, 51951))
    require(('inet', UID) not in tables())
    _profile_p_net('apply')
    require(service('openclash') == row and observe._applied(EFFECTIVE, tag, profile='P') == receipt)
    return tag, mode, receipt


def proxy_check():
    import oc_tx
    oc_tx.require_clock()
    # Never perform a repair or infer admission from a service check.
    registered()
    require(read(INCLUDE)==PROXY_HOOK)
    if ax6_profile() == 'P':
        proxy_check_p()
        require(read(INCLUDE)==PROXY_HOOK)
        return
    row=service('openclash')
    tag=row['env']['AX6_CORE_TX']
    require(re.fullmatch('[a-f0-9-]{36}',tag))
    mode=row['env']['AX6_GUARD_MODE']
    require(mode in ('proxy','redirect') and
            run('uci','-q','get','openclash.config.ax6_guard_mode').strip()==mode.encode())
    pid=observe._process(row,'AX6_CORE_TX',tag,Path('/etc/openclash/core/clash_meta'),
                         mode=mode,uid=51951)
    receipt=observe._applied(EFFECTIVE,tag)
    require(observe.proxy_socket(pid,7890 if mode=='proxy' else 7892,51951))
    if ('inet','ax6_guard_net') in tables():
        import generation
        generation.Window(lambda:rule_image(mode=mode)).snapshot()
    else:
        require(startup_closed())
    require(service('openclash')==row and observe._applied(EFFECTIVE,tag)==receipt)
    require(read(INCLUDE)==PROXY_HOOK)


def config_hash(path=None):
    if path is None:
        path=CONFIG
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_uid
                and not st.st_mode & 0o022 and 0<st.st_size<=4194304)
        remaining=st.st_size
        if remaining >= 1048576:
            # Use the package's fixed OpenSSL utility only for large files.
            # A short-lived process keeps the provider off the resident heap.
            # Pass one already-checked file as stdin, no path or credentials.
            result=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-binary'],
                stdin=f,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                check=True,timeout=1.5,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
            require(not result.stderr and len(result.stdout)==32 and f.tell()==remaining)
            value=result.stdout.hex()
        else:
            h=sha256()
            while remaining:
                chunk=f.read(min(remaining,65536))
                require(chunk)
                h.update(chunk)
                remaining-=len(chunk)
            value=h.hexdigest()
        require(not f.read(1))
        after=path.lstat()
        require(os.path.samestat(after,st) and st.st_ctime_ns==after.st_ctime_ns
                and after.st_size==st.st_size and st.st_mtime_ns==after.st_mtime_ns)
        return value


def observe_now(window=None):
    return _observe(window,None)


def startup_closed():
    # The UID barrier is mandatory even before the first policy is installed.
    # A newly provisioned device may not yet have a service-lease table.
    return not live(UID) and (('inet',LEASE) not in tables() or not live(LEASE))


def _observe(window, startup, reader=None):
    read_services=group if reader is None else reader
    batch=read_services()
    core=batch['openclash']
    tag=core['env']['AX6_CORE_TX']
    mode=core['env']['AX6_GUARD_MODE']
    require(mode in ('redirect','proxy') and read(INCLUDE)==PROXY_HOOK)
    if startup is None and window is None:
        # Bind the process mode to both directions of the actual profile
        # before signing and again before consuming the signed request.
        import generation
        window=generation.Window(lambda:rule_image(mode=mode))
    rules=window.snapshot() if window else None
    binaries=tuple(Path(s) for s in ('/etc/openclash/core/clash_meta','/bin/busybox','/usr/sbin/dnsmasq'))
    if startup is not None:
        require(startup==tag and startup_closed())
    config=config_hash()
    def get(name):
        nonlocal batch
        if not batch:
            batch=read_services()
        item=batch.pop(name)
        if name=='openclash-watchdog':
            script='/usr/share/openclash/openclash_watchdog.sh'
            require(item['watcher']==[script])
            pid=item['pid']
            require(type(pid) is int and pid>1)
            argv=observe._read(Path('/proc')/str(pid)/'cmdline',4096).split(b'\0')
            require(argv==[b'/bin/sh',script.encode(),b''])
        return item
    ready=observe.observe_service(tag,mode,get,binaries,EFFECTIVE,
                None,
                lambda: rules==window.snapshot() if window else startup_closed() and config==config_hash(),
                1053,bundle=observe.listeners)
    if window:
        window.consistent()
    require(not batch)
    return lease.Instance.from_ready(digest(encode([rules,config,digest(read(EFFECTIVE))])),ready)


def probe(site,family,transport,rr):
    # Only a single direct A or AAAA for an independently supplied canary.
    # No CNAME, extra records, arbitrary hostnames or remote query destinations.
    labels=site['name'].split('.')
    require(1<len(labels)<12 and all(re.fullmatch('[a-z0-9-]{1,63}',s) for s in labels))
    host=b''.join(bytes([len(s)])+s.encode() for s in labels)+b'\0'
    require(len(host)<=255)
    question=host+struct.pack('!HH',rr,1)
    qid=os.urandom(2)
    query=qid+bytes.fromhex('01000001000000000000')+question
    addr='127.0.0.1' if family==4 else '::1'
    tcp=transport=='tcp'
    until=lease.boottime()+.08
    def arm(s):
        remaining=until-lease.boottime()
        if remaining<=0:
            raise TimeoutError
        s.settimeout(remaining)
    def get(s,n):
        out=b''
        while len(out)<n:
            arm(s)
            b=s.recv(n-len(out))
            require(b)
            out+=b
        return out
    with socket.socket(socket.AF_INET if family==4 else socket.AF_INET6,
            socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        arm(s)
        s.connect((addr,1053))
        arm(s)
        if tcp:
            s.sendall(struct.pack('!H',len(query))+query)
            n=int.from_bytes(get(s,2),'big')
            require(n<=1024)
            reply=get(s,n)
        else:
            require(s.send(query)==len(query))
            arm(s)
            reply=s.recv(1025)
    require(reply[:2]==qid and reply[2:4] in (b'\x81\x80',b'\x85\x80')
            and reply[4:12]==bytes.fromhex('0001000100000000') and reply[12:len(query)]==question)
    answer=reply[len(query):]
    address=ipaddress.ip_address(site['a' if rr==1 else 'aaaa']).packed
    require(len(address)==(4 if rr==1 else 16))
    valid=(answer[:6]==b'\xc0\x0c'+struct.pack('!HH',rr,1)
            and answer[10:]==struct.pack('!H',len(address))+address)
    # An answer already buffered on a socket may be delivered after the
    # deadline, including when the monitor was suspended during decoding.
    return valid and lease.boottime()<until


# Admission is stronger than observation. A healthy old core is not
# evidence that a half-applied change or pending recovery is safe. These
# local markers can veto an approval, never create one.
PENDING=tuple(map(Path,(
    '/etc/openclash/config/.ax6-transaction/intent',
    '/tmp/lock/openclash_subs.pending',
    '/tmp/lock/openclash_subs.pending.failed',
    '/etc/ax6-openclash-transaction/state',
    '/etc/ax6-openclash-transaction/review',
    '/etc/openclash/config/.ax6-transaction/selection')))
JOBS=Path('/var/run/ax6-openclash-jobs/state')


def admission_ready():
    import oc_tx
    oc_tx.require_clock()
    for path in PENDING:
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError('incomplete local transaction')
    try:
        JOBS.lstat()
    except FileNotFoundError:
        return True
    check_dir(JOBS.parent)
    boot=Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    require(len(boot)==36 and read(JOBS,256)==b'ax6-v1 '+boot+b' idle absent 0 -\nend\n')
    return True


def fresh_session(inst):
    from retire import sessions
    require(sessions.idle(inst.service.mode))
    return inst


def request():
    admission_ready()
    from retire import clearance
    check_dir(TRUST)
    ticket=clearance.capture(sys.modules[__name__])
    site=json.loads(read(TRUST/'canary.json',512))
    require(set(site)=={'name','a','aaaa'})
    deadline=ticket['deadline'] if ticket else int(lease.boottime())+600
    import oc_tx
    inst=fresh_session(observe_now())
    active=oc_tx.activation(sys.modules[__name__],inst)
    return {'schema':'AX6-LEASE-4','epoch':epoch(),'activation':active,'instance':dataclasses.asdict(inst),
            'deadline':deadline,'site':site,'retirement':ticket}


def authorize():
    admission_ready()
    check_dir(TRUST)
    msg=read(RUN/'request',4096)
    verify=verify_approval.verifier(['/usr/bin/usign'],read(TRUST/'policy.pub'),read(TRUST/'witness.pub'))
    for role in ('policy','witness'):
        require(verify(role,msg,read(RUN/(role+'.sig'),512)))
    data=json.loads(msg)
    inst=observe_now()
    from retire import clearance
    ticket=clearance.capture(sys.modules[__name__])
    require(not ticket or data['deadline']==ticket['deadline'])
    import oc_tx
    active=oc_tx.activation(sys.modules[__name__],inst)
    expected={'schema':'AX6-LEASE-4','retirement':ticket,'activation':active,'epoch':epoch(),'instance':dataclasses.asdict(inst),
              'deadline':data['deadline'],'site':json.loads(read(TRUST/'canary.json',512))}
    require(msg==encode(expected) and type(data['deadline']) is int
            and lease.boottime()+5<data['deadline']<=int(lease.boottime())+600)
    return fresh_session(inst),data


def authority():
    check_dir(TRUST)
    return tuple(digest(read(p,limit)) for p,limit in (
        (TRUST/'policy.pub',512),(TRUST/'witness.pub',512),(TRUST/'canary.json',512),
        (RUN/'request',4096),(RUN/'policy.sig',512),(RUN/'witness.sig',512),(RUN/'activation',1024)))


def input_stats(paths):
    # Cheap checks at every ownership boundary, *in addition to* one full
    # content read per tick. Coarse flash timestamps alone cannot prove bytes.
    def fingerprint(path):
        st=path.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_uid and
                not st.st_mode & 0o022 and 0<st.st_size<=4194304)
        return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
    return tuple(map(fingerprint,paths))


def monitor():
    from retire import clearance
    import oc_tx
    import generation
    active=False
    from nft_view import Renewals
    from kernel_view import Mirror
    mirror=Mirror()
    renewals=Renewals()
    window=generation.Window(lambda:rule_image(active,renewals=renewals,mirror=mirror))
    with lock('owner'):
        with lock('enrollment'),lock('writer'):
            require(not live(UID) and not live(LEASE))
            rt=sys.modules[__name__]
            paths=oc_tx.inputs(rt)
            file_ids=input_stats(paths)
            content=tuple(map(config_hash,paths))
            source=authority()
            inst,data=authorize()
            require(oc_tx.inputs(rt)==paths and input_stats(paths)==file_ids
                    and tuple(map(config_hash,paths))==content)
            def proof(view=None):
                return admission_ready() and clearance.recheck(rt,data['retirement'],view=view)
            require(authority()==source and proof())
            invalidate()  # consume before first kernel grant, even across SIGKILL
            mine=epoch()
        def owned(_):
            return epoch()==mine
        def valid(instance):
            return (owned(instance) and input_stats(paths)==file_ids and
                    authority()==source and (watch is None or watch.valid()) and
                    proof(watch.view if watch is not None else None) and
                    (watch is None or watch.valid()))
        def apply(batch):
            nonlocal active
            require(batch in (lease.OPEN,lease.RENEW,lease.CLOSE))
            with lock('writer'):
                require(owned(inst))
                if batch==lease.CLOSE:
                    close()
                    return True
                require(valid(inst) and lease.boottime()<data['deadline']-lease.TTL-lease.BUDGET)
                if batch==lease.OPEN:
                    # Under writer, after both health observations. Do not
                    # interrupt active clients on regular in-epoch renewals.
                    fresh_session(inst)
                window.consistent()
                body=batch+batch.replace(LEASE.encode(),UID.encode())
                run(NFT,'-f','-',body=body,timeout=health.publication_timeout())
                window.reset()
                active=True
                # A failed publication always goes to Health._stop. Validate
                # both live timer sets and every rule in the final post-read.
                return True
        watch=None
        try:
            import service_batch
            ticket=data['retirement']
            if ticket and ticket['pending']:
                from retire.roster_watch import Watch
                watch=Watch(rt,mine,source[3],ticket)
            health=lease.Health(inst,lambda:_observe(window,None,collector.read),lambda *a:probe(data['site'],*a),apply,valid,
                                owner=owned,deadline=data['deadline'])
            while True:
                require(owned(inst) and input_stats(paths)==file_ids and
                        tuple(map(config_hash,paths))==content)
                if watch is not None:
                    watch.advance()
                with service_batch.Batch() as collector:
                    if not health.tick():
                        break
                window.reset()
                time.sleep(lease.next_delay(health.due,lease.boottime()))
        finally:
            with lock('writer'):
                if owned(inst):
                    try:
                        invalidate()
                    finally:
                        close()
                # The owner lock still excludes a successor. Old challenges
                # cannot be used after a crash or a change of epoch.
                if watch is not None:
                    watch.query.unlink(missing_ok=True)
                    watch.answer.unlink(missing_ok=True)


def main(args):
    require(os.geteuid()==0 and sys.flags.isolated and sys.flags.dont_write_bytecode)
    os.umask(0o077)
    if len(args)==2 and args[0]=='event':
        event(args[1])
        if args[1]=='boot' and ax6_profile()!='P':
            import deny
            deny.apply(sys.modules[__name__],cold=True)
        elif args[1] in ('stop','openclash','revoke') and ax6_profile()=='P':
            _profile_p_net('clear')
    elif args and args[0].startswith('oc-'):
        import oc_tx
        oc_tx.main(sys.modules[__name__],args)
    elif args==['register-proxy']:
        register_proxy()
    elif args==['proxy-reload']:
        event('fw4')
        proxy_check()
    elif args==['proxy-check']:
        proxy_check()
    elif args==['retire']:
        from retire import clearance
        with lock('enrollment'):
            clearance.reconcile(sys.modules[__name__])
    elif args==['deny']:
        import deny
        with lock('enrollment'):
            deny.apply(sys.modules[__name__])
    elif args==['propose']:
        with lock('enrollment'),lock('writer'):
            require(not live(UID) and not live(LEASE))
            sys.stdout.buffer.write(encode(request()))
    elif args==['monitor']:
        monitor()
    elif args==['selftest']:
        import controller, deny, full_update, joint_gate, update, kernel_view, service_batch
        from retire import ordered, revocation, zt_dynamic, zt_multi_gate, nss_drain, ecm, clearance, roster_watch, tap
        full_update.prepare()
        require(verify_approval.wait_supported())
        print('AX6_GUARD_V2_IMPORT_OK')
    else:
        return 64
    return 0


if __name__=='__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        if type(exc) is lease.Closed:
            phase=getattr(exc,'phase',None)
            if type(phase) is not str or phase not in (
                    'owner','cutoff','preflight','dns','post-dns','revalidate',
                    'commit','readback','cancel'):
                phase='unconfirmed'
            print('AX6 Guard HOLD Closed',phase,file=sys.stderr)
        else:
            print('AX6 Guard HOLD',type(exc).__name__,file=sys.stderr)
        sys.exit(1)
