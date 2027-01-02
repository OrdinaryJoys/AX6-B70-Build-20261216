# SPDX-License-Identifier: GPL-2.0-only
"""Privileged local OpenClash operations. No caller-supplied commands."""
import os
from pathlib import Path
import re
import socket
import stat
import tempfile
import time

ROOT=Path('/etc/openclash')
RAW=ROOT/'config'
STATE=RAW/'.ax6-transaction'
LIMIT=4*1024*1024
CORE_BUILD_EPOCH = 1791776654
CORE_MAX_SANE_EPOCH = 4102444800

def require_clock():
    # Necessary floor + upper sanity ceiling against unauthenticated NTP spoofing.
    # Deadlines remain in the original monotonic domain.
    now_ns = time.time_ns()
    if now_ns < CORE_BUILD_EPOCH * 1_000_000_000 or now_ns > CORE_MAX_SANE_EPOCH * 1_000_000_000:
        raise RuntimeError('OpenClash clock outside safe bounds')



def require(test):
    if not test:
        raise ValueError('OpenClash transaction refused')


def directory(p):
    info=p.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_uid and
            not info.st_mode & 0o022 and p.resolve()==p)


def safe(p,limit=LIMIT):
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        before=os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and not before.st_uid and
                not before.st_mode & 0o022 and before.st_nlink==1 and
                0<before.st_size<=limit)
        data=f.read(limit+1)
        after=p.lstat()
        require(os.path.samestat(before,after) and before.st_ctime_ns==after.st_ctime_ns
                and len(data)==before.st_size)
        return data


def syncdir(p):
    d=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(d)
    finally:
        os.close(d)


# The oc-journal lock serializes all persistent writers. Reserve one
# unpredictable name *per directory*, on the destination filesystem. A
# complete zero-length marker is created in a single operation before a
# payload exists. Do not glob or delete legacy names or operator data.
_RUNTIME=Path('/tmp/ax6-guard-v2')
_MANAGED=(ROOT,RAW,STATE,Path('/etc/config'),ROOT/'proxy_provider',ROOT/'rule_provider',_RUNTIME)


def _label(create):
    if not present(STATE):
        if not create:
            return None
        directory(RAW)
        STATE.mkdir(0o700)
        syncdir(RAW)
    directory(STATE)
    require(stat.S_IMODE(STATE.stat().st_mode)==0o700)
    labels=[p for p in STATE.iterdir() if p.name.startswith('.writer-')]
    if not labels:
        if not create:
            return None
        marker=STATE/('.writer-'+os.urandom(16).hex())
        fd=os.open(marker,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        syncdir(STATE)
    else:
        require(len(labels)==1)
        marker=labels[0]
    require(re.fullmatch('[.]writer-[0-9a-f]{32}',marker.name))
    st=marker.lstat()
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600 and
            st.st_uid==st.st_size==0 and st.st_nlink==1)
    return '.ax6-publish.'+marker.name[8:]


def _vacate(parent,label):
    import fcntl
    slot=parent/label
    if present(slot):
        directory(parent)
        info=slot.lstat()
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and
                not info.st_uid and info.st_nlink==1 and info.st_size<=LIMIT)
        fd=os.open(slot,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(os.path.samestat(info,os.fstat(fd)) and os.path.samestat(info,slot.lstat()))
            slot.unlink()
            syncdir(parent)
        finally:
            os.close(fd)
    return slot


def _reclaim():
    label=_label(False)
    if label:
        for parent in _MANAGED:
            _vacate(parent,label)


def put(dest,data):
    import fcntl
    directory(dest.parent)
    require(type(data) is bytes and 0<len(data)<=LIMIT)
    if dest.parent in _MANAGED:
        tmp=_vacate(dest.parent,_label(True))
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    else:
        # Volatile private UCI workspaces have a separate owner and lifetime.
        require(str(dest).startswith('/tmp/'))
        fd,name=tempfile.mkstemp(prefix='.ax6-publish.',dir=dest.parent)
        tmp=Path(name)
    with os.fdopen(fd,'wb') as f:
        info=os.fstat(fd)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(f.write(data)==len(data))
            f.flush()
            os.fsync(fd)
            require(safe(tmp)==data and os.path.samestat(info,tmp.lstat()))
            os.replace(tmp,dest)
            syncdir(dest.parent)
        finally:
            if present(tmp):
                require(os.path.samestat(info,tmp.lstat()))
                tmp.unlink()
                syncdir(tmp.parent)


def install(src,dst):
    require(dst.parent==ROOT and re.fullmatch('[A-Za-z0-9_-][A-Za-z0-9_.-]*[.]ya?ml',dst.name)
            and src.name==dst.name and re.fullmatch('/tmp/ax6-render[.][A-Za-z0-9]{8}',str(src.parent)))
    directory(ROOT)
    directory(src.parent)
    body=safe(src)
    if os.path.lexists(dst) and safe(dst)==body and dst.lstat().st_mode & 0o7777==0o600:
        return
    put(dst,body)


def ready(r,tag,mode,port):
    require_clock()
    allowed=('proxy','redirect','autonomous') if r.ax6_profile()=='P' else ('proxy','redirect')
    require(re.fullmatch('[0-9a-f-]{36}',tag) and mode in allowed)
    require(1024<=port<=65535 and port not in (7874,7890,7892))
    row=r.service('openclash')
    pid=r.observe._process(row,'AX6_CORE_TX',tag,ROOT/'core/clash_meta',mode=mode,uid=51951)
    if mode=='autonomous':
        require(r.observe.proxy_socket(pid,7890,51951) and r.observe.proxy_socket(pid,7892,51951))
    else:
        require(r.observe.proxy_socket(pid,7890 if mode=='proxy' else 7892,51951))
    require(r.observe.listener(pid,port,51951))
    for proto in ('tcp','udp'):
        require(r.observe.listener(pid,7874,51951,proto))
    # An unauthenticated local request must be challenged. Never pass a
    # dashboard token to curl, an argument vector or the child environment.
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.settimeout(.4)
        sock.connect(('127.0.0.1',port))
        sock.sendall(b'GET /group HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
        with sock.makefile('rb') as f:
            require(f.readline(256).startswith(b'HTTP/1.1 401 '))
    require(r.service('openclash')==row)


def wait(fn):
    deadline=time.monotonic()+5
    while True:
        try:
            fn()
            return
        except Exception:
            if time.monotonic()>=deadline:
                raise
            time.sleep(.14)


def main(r,args):
    if len(args)==2 and args[0]=='oc-scratch':
        import oc_temp
        return oc_temp.claim_ui(r,Path(args[1]))
    if len(args)==2 and args[0]=='oc-interval':
        import oc_schedule
        return oc_schedule.due(r,'subscription',interval=args[1])
    if len(args)==2 and args[0] in ('oc-cron','oc-due'):
        import oc_schedule
        return (oc_schedule.due if args[0]=='oc-due' else oc_schedule.main)(r,args[1])
    if args[0] in ('oc-control','oc-upload','oc-info','oc-remove','oc-rename','oc-create','oc-subscribe','oc-refresh'):
        import oc_ui
        if args[0] in ('oc-upload','oc-info','oc-subscribe') and len(args)>1:
            import oc_temp
            with oc_temp.consumer(r,Path(args[1])) as fd:
                return oc_ui.main(r,args,scratch_fd=fd)
        oc_ui.main(r,args)
    elif args==['oc-current']:
        with r.lock('oc-journal'):
            import oc_temp
            oc_temp.sweep(r)
            require(r.admission_ready())
            tag=r.service('openclash')['env']['AX6_CORE_TX']
            observed=r._observe(None,tag)
            activation(r,observed)
            raw=r.run('uci','-q','get','openclash.config.cn_port').strip()
            require(re.fullmatch(rb'[1-9][0-9]{3,4}',raw))
            ready(r,tag,observed.service.mode,int(raw))
            require(r._observe(None,tag)==observed and r.admission_ready())
            activation(r,observed)
    elif args[0]=='oc-owner' and len(args)==2:
        require(re.fullmatch('[1-9][0-9]{0,8}',args[1]))
        print('start:'+owner_id(r,int(args[1])))
    elif args[0]=='oc-fetch' and len(args)==2:
        fetch(r,Path(args[1]))
    elif args[0]=='oc-ready' and len(args)==4:
        wait(lambda:ready(r,args[1],args[2],int(args[3])))
    elif args[0]=='oc-joint' and len(args)==2:
        if r.ax6_profile()=='P':
            wait(lambda:r.proxy_check_p(args[1]))
        else:
            wait(lambda:require(r._observe(None,args[1]).valid()))
    else:
        with r.lock('oc-journal'):
            if args[0]=='oc-install' and len(args)==5:
                register_render(r,Path(args[1]),Path(args[2]),args[3],args[4])
            elif args[0]=='oc-defer' and len(args)==2:
                defer(r,args[1])
            elif args[0]=='oc-discard' and len(args)==1:
                r.event('subscription')
                require(recover(r,'deferred'))
            elif args[0]=='oc-publish' and len(args)==5:
                publish(r,Path(args[1]),Path(args[2]),args[3],args[4])
            elif args[0]=='oc-enter' and len(args) in (3,4):
                if len(args)==4:
                    import oc_temp
                    folder=Path(args[3])
                    require(folder.name.startswith('ax6-render.'))
                    oc_temp.sweep(r,folder,6)
                enter(r,Path(args[1]),args[2])
            elif args[0]=='oc-confirm' and len(args)==5:
                confirm(r,args[1],Path(args[2]),args[3],args[4])
            elif args[0]=='oc-recover' and len(args)==1:
                import oc_temp
                oc_temp.sweep(r)
                recover(r)
            elif args[0]=='oc-unwind' and len(args)==2:
                require(not recover(r,args[1]))
            else:
                raise ValueError('unknown local action')


INTENT=STATE/'intent'
SELECTION=STATE/'selection'
BOOT=Path('/proc/sys/kernel/random/boot_id')
OPTIONS=Path('/etc/config/openclash')


def name_ok(dst):
    directory(ROOT)
    directory(RAW)
    require(dst.parent==RAW and re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}[.]ya?ml',dst.name))


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def header(r):
    if not present(STATE):
        return None
    directory(STATE)
    require(stat.S_IMODE(STATE.stat().st_mode)==0o700)
    if not present(INTENT):
        return None
    import json
    body=safe(INTENT,2048)
    h=json.loads(body)
    keys={'name','boot','owner','old','new','render','next','tag'}
    require(set(h) in (keys,keys|{'options'},keys|{'options','variants'}) and r.encode(h)==body)
    if 'options' in h:
        require(not h['tag'] and type(h.get('variants',{})) is dict
                and h.get('variants',{}).keys()<={'0','1'})
        for pair in [h['options'],*h.get('variants',{}).values()]:
            require(type(pair) is list and len(pair)==2 and
                    all(re.fullmatch('[a-f0-9]{64}',x) for x in pair))
    name_ok(RAW/h['name'])
    require(h['owner']=='deferred' or re.fullmatch(r'(?:start:)?[1-9][0-9]*:[0-9]+',h['owner']))
    require(re.fullmatch('[a-f0-9-]{36}',h['boot']))
    require(h['tag']=='' or re.fullmatch('[a-f0-9-]{36}',h['tag']))
    if h['owner']=='deferred':
        require(not h['tag'] and h['next'] is None)
    require(all(x is None or re.fullmatch('[a-f0-9]{64}',x)
                for x in (h['old'],h['new'],h['render'],h['next'])))
    require(h['new'] and h['old']!=h['new'])
    return h


def owner_id(r,pid):
    buf=(Path('/proc')/str(pid)/'stat').read_bytes()
    return f'{pid}:{r.observe._start(buf,pid)}'


def owner_valid(r,owner):
    owner=owner.removeprefix('start:')
    require(re.fullmatch(r'[1-9][0-9]*:[0-9]+',owner))
    pid,tick=map(int,owner.split(':'))
    try:
        buf=(Path('/proc')/str(pid)/'stat').read_bytes()
    except FileNotFoundError:
        return False
    fields=buf.rpartition(b') ')[2].split()
    if fields and fields[0] in (b'Z',b'X',b'x'):
        return False
    return r.observe._start(buf,pid)==tick


def clear():
    # The intent is the only commit point. A crash after its removal
    # leaves private backup files, never an ambiguous new publication.
    INTENT.unlink()
    syncdir(STATE)
    cleanup()


def cleanup():
    for n in ('raw.prev','rendered.prev','options.prev'):
        (STATE/n).unlink(missing_ok=True)
    syncdir(STATE)


def current(r,p):
    return r.digest(safe(p)) if present(p) else None


def options_state(r,h):
    if 'options' not in h:
        return
    require(not r.run('uci','-q','changes','openclash').strip())
    require(current(r,OPTIONS) in [x[1] for x in (h['options'],*h.get('variants',{}).values())])
    require(current(r,STATE/'options.prev')==h['options'][0])


def preserve_flags(r,prior,body,diff):
    """UI enable/disable may overlap a staged subscription. Before
    publishing a flag record its exact new image and the matching rollback
    image. No partial comparison of UCI sections or user-supplied deltas."""
    h=header(r)
    if not h or 'options' not in h:
        return
    options_state(r,h)
    require(set(diff)=={'enable'} and safe(OPTIONS)==prior)
    flag=diff['enable']
    after=r.digest(body)
    if after==h['options'][1]:
        return
    require(flag in ('0','1'))
    import oc_ui
    old=oc_ui.render(r,safe(STATE/'options.prev'),diff)
    pair=[r.digest(old),after]
    mapping=h.setdefault('variants',{})
    if flag in mapping:
        require(mapping[flag]==pair)
    else:
        mapping[flag]=pair
        put(INTENT,r.encode(h))


def options_rollback(r,h,restore):
    import oc_ui
    require(not r.run('uci','-q','changes','openclash').strip())
    seen=current(r,OPTIONS)
    pairs={None:h['options'],**h.get('variants',{})}
    if any(seen==prior for prior,_ in pairs.values()):
        return  # original, never published, or already restored
    matches=[(flag,old) for flag,(old,new) in pairs.items() if seen==new]
    require(len(matches)==1)
    flag,old=matches[0]
    data=safe(STATE/'options.prev')
    require(r.digest(data)==h['options'][0])
    if flag is not None:
        data=oc_ui.render(r,data,{'enable':flag})
    require(r.digest(data)==old)
    restore.append((OPTIONS,data,seen))


def recover(r,owner=''):
    _reclaim()
    h=header(r)
    if not h:
        if present(STATE):
            cleanup()
        return False
    if h['owner']=='deferred':
        if not owner:
            return False
        require(owner=='deferred')
    elif owner:
        require(owner==h['owner'] and h['boot']==BOOT.read_text().strip() and owner_valid(r,owner))
    else:
        require(h['boot']!=BOOT.read_text().strip() or not owner_valid(r,h['owner']))
    # Check both files before replacing either. Never overwrite a third
    # party's superseding contents. Both restores are idempotent.
    paths=[(RAW/h['name'],h['old'],h['new'],STATE/'raw.prev'),
           (ROOT/h['name'],h['render'],h['next'],STATE/'rendered.prev')]
    restore=[]
    for p,prior,candidate,backup in paths:
        seen=current(r,p)
        if seen==prior:
            continue
        require(candidate is not None and candidate==seen)
        data=safe(backup) if prior is not None else None
        require(data is None or r.digest(data)==prior)
        restore.append((p,data,seen))
    if 'options' in h:
        options_rollback(r,h,restore)
    for p,data,seen in restore:
        if p==OPTIONS:
            require(not r.run('uci','-q','changes','openclash').strip())
        require(current(r,p)==seen)
        if data is None:
            p.unlink()
            syncdir(p.parent)
        else:
            put(p,data)
    clear()
    return True


def selected(r):
    import subprocess
    try:
        return r.run('uci','-q','get','openclash.config.config_path').decode().removesuffix('\n')
    except subprocess.CalledProcessError:
        require(r.run('uci','-q','get','openclash.config').strip())
        # A missing config_path has no selected profile. Never pick an
        # arbitrary existing YAML or the first completed download.
        return ''


def selection(r):
    import json
    if not present(SELECTION):
        return None
    directory(STATE)
    require(stat.S_IMODE(STATE.stat().st_mode)==0o700)
    body=safe(SELECTION,2048)
    h=json.loads(body)
    require(set(h)=={'old','new','boot','owner'} and r.encode(h)==body)
    require(re.fullmatch('[0-9a-f-]{36}',h['boot']) and
            re.fullmatch('[1-9][0-9]*:[0-9]+',h['owner']))
    for state in (h['old'],h['new']):
        require(set(state)=={'config_path','enable'} and state['enable'] in ('','0','1'))
        path=state['config_path']
        if path:
            name_ok(Path(path))
            require(str(Path(path))==path)
    return h


def selection_owner(r):
    active=selection(r)
    owner=os.environ.get('AX6_UI_OWNER')
    if active:
        running_owner(r,active,owner)
    else:
        require(not owner)


def publish(r,src,dst,need,owner,*,options=None):
    # A fresh download lives only in the job's private volatile workspace.
    # Older local callers own a pre-existing temporary sibling. Never guess
    # or reclaim those names after a crash.
    legacy=src.parent==RAW
    if legacy:
        require(re.fullmatch('[.]ax6-sub[.](?:[A-Za-z0-9]{6}|[a-z0-9_]{8})',src.name))
    else:
        require(re.fullmatch(r'/tmp/ax6-openclash-sub[.][a-zA-Z0-9]{6}/stage[.]yaml',str(src)))
        directory(src.parent)
        require(stat.S_IMODE(src.parent.stat().st_mode)==0o700)
    require(stat.S_IMODE(src.lstat().st_mode)==0o600)
    body=safe(src)
    publish_data(r,body,dst,need,owner,options=options,source=src)
    if legacy:
        require(safe(src)==body)
        src.unlink()
        syncdir(src.parent)


def publish_data(r,body,dst,need,owner,*,options=None,source=None):
    require_clock()
    selection_owner(r)
    name_ok(dst)
    require(type(body) is bytes and 0<len(body)<=LIMIT)
    _reclaim()
    require((need=='3' if options else need in ('0','1','2')) and owner_valid(r,owner))
    h=header(r)
    choice=selected(r)
    require(options is not None or (need!='0')==(str(dst)==choice))
    if h:
        require(need=='0' and h['name']!=dst.name)
        running_owner(r,h,owner)
    old=current(r,dst)
    if need!='0':
        require(r.digest(body)!=old)
        tag=''
        if need=='1':
            active=r.service('openclash')
            require(active['running'] is True)
            tag=active['env']['AX6_CORE_TX']
            require(re.fullmatch('[a-f0-9-]{36}',tag))
        target=ROOT/dst.name
        STATE.mkdir(0o700,exist_ok=True)
        directory(STATE)
        require(stat.S_IMODE(STATE.stat().st_mode)==0o700)
        syncdir(RAW)
        cleanup()
        if old is not None:
            prior=safe(dst)
            require(r.digest(prior)==old)
            put(STATE/'raw.prev',prior)
        before=safe(target) if present(target) else None
        if before is not None:
            put(STATE/'rendered.prev',before)
        h=dict(name=dst.name,boot=BOOT.read_text().strip(),owner=owner,old=old,new=r.digest(body),
               render=r.digest(before) if before is not None else None,next=None,tag=tag)
        if options:
            before,after=options
            require(safe(OPTIONS)==before)
            put(STATE/'options.prev',before)
            h['options']=[r.digest(before),r.digest(after)]
        put(INTENT,r.encode(h))
    require(source is None or safe(source)==body)
    require(current(r,dst)==old and selected(r)==choice)
    require_clock()
    put(dst,body)
    require(safe(dst)==body)
    if options:
        require(safe(OPTIONS)==before)
        put(OPTIONS,after)


def running_owner(r,h,owner):
    require(owner and h['owner']==owner and h['boot']==BOOT.read_text().strip()
            and owner_valid(r,owner))


def staged(r,h):
    options_state(r,h)
    raw=RAW/h['name']
    require(not h['tag'] and h['next'] is None and selected(r)==str(raw)
            and current(r,raw)==h['new'] and current(r,ROOT/h['name'])==h['render'])


def defer(r,owner):
    h=header(r)
    running_owner(r,h,owner)
    staged(r,h)
    h['owner']='deferred'
    put(INTENT,r.encode(h))


def enter(r,raw,owner):
    require_clock()
    _reclaim()
    selection_owner(r)
    name_ok(raw)
    require(owner_valid(r,owner) and str(raw)==selected(r))
    h=header(r)
    if owner.startswith('start:'):
        if h and h['owner']=='deferred':
            require(raw.name==h['name'])
            staged(r,h)
            h.update(owner=owner,boot=BOOT.read_text().strip())
            put(INTENT,r.encode(h))
        elif h:
            recover(r)
            h=None
    else:
        require(h)
    if h:
        running_owner(r,h,owner)
        require(raw.name==h['name'] and current(r,raw)==h['new'])
    result=r.digest(safe(raw))
    print(input_stamp(r,result,h))


def input_stamp(r,result,h):
    require(not r.run('uci','-q','changes','openclash').strip())
    return result+':'+r.digest(safe(OPTIONS))+(':journal' if h else '')


def matching(r,raw,expected,owner):
    selection_owner(r)
    name_ok(raw)
    h=header(r)
    result=current(r,raw)
    require(result and expected==input_stamp(r,result,h) and
            selected(r)==str(raw) and owner_valid(r,owner))
    if h:
        running_owner(r,h,owner)
        options_state(r,h)
        require(raw.name==h['name'] and result==h['new'])
    else:
        require(owner.startswith('start:'))
    return h


def register_render(r,src,dst,owner,expected):
    h=matching(r,RAW/dst.name,expected,owner)
    if h:
        require(dst==ROOT/h['name'] and current(r,dst)==h['render'] and h['next'] is None)
        h['next']=r.digest(safe(src))
        put(INTENT,r.encode(h))
    # Every publication, including first boot without a subscription
    # journal, invalidates the previous activation before replacing files.
    # An incomplete activation never matches a completed receipt.
    rendered=r.digest(safe(src))
    put(r.RUN/'activation',r.encode(['staging',owner,expected,dst.name,rendered]))
    install(src,dst)
    require(current(r,dst)==rendered)


def enabled_profile(r):
    """Canonical committed settings from the same UCI parser as procd.

    Ignore only subscription sources and the separately validated calendar.
    Preserve option values, list order, section order and named identities.
    Projection and secret-bearing UCI output stay in these two local processes.
    """
    import json
    from oc_schedule import KEYS
    before=r.config_hash(OPTIONS)
    require(not r.run('uci','-q','changes','openclash').strip())
    script="""
let c=require("uci").cursor(), sections=[];
if (!c || !c.load("openclash") ||
    !c.foreach("openclash",null,(s)=>{
        if (s[".type"]!="config_subscribe") push(sections,s);
    })) exit(1);
print(sprintf("%J",sections));
"""
    data=r.run('/usr/bin/ucode','-e',script,timeout=1)
    require(0<len(data)<=8*1024*1024 and before==r.config_hash(OPTIONS)
            and not r.run('uci','-q','changes','openclash').strip())
    sections=json.loads(data)
    require(type(sections) is list and sections)
    projected=[]
    main=False
    for row in sections:
        require(type(row) is dict and type(row['.type']) is str and
                type(row['.anonymous']) is bool and type(row['.name']) is str)
        row.pop('.index',None)
        if row['.anonymous']:
            del row['.name']
        if row.get('.name')=='config':
            require(not main and row['.type']=='openclash' and row.get('enable')=='1')
            main=True
            for option in KEYS:
                if option!='enable':
                    row.pop(option,None)
        require(row['.type']!='config_subscribe')
        projected.append(row)
    require(main)
    return r.digest(r.encode(projected))


def inputs(r):
    raw=Path(selected(r))
    name_ok(raw)
    return (raw,ROOT/raw.name,OPTIONS)


def receipt(r,inst,raw):
    name_ok(raw)
    core=inst.service
    require(inst.valid() and selected(r)==str(raw))
    profile=enabled_profile(r)
    # Only a confirmed core can anchor the rendered bytes. An independently
    # recovered resolver may use a *new* dual approval for this same core.
    return r.encode(['active-v2',core.boot,core.scope,inst.tag,core.mode,profile,
                     core.core_pid,core.core_inc,core.starts[0],core.pid_keys[:2],
                     r.digest(str(raw).encode()),r.config_hash(raw),
                     r.config_hash(ROOT/raw.name),r.config_hash(),
                     r.digest(r.observe._applied(r.EFFECTIVE,inst.tag))])


def activation(r,inst):
    r.check_dir(r.RUN)
    path=r.RUN/'activation'
    before=r.read(path,1024)
    raw=Path(selected(r))
    require(before==receipt(r,inst,raw)==r.read(path,1024))
    return r.digest(before)


def confirm(r,tag,raw,expected,owner):
    require_clock()
    h=matching(r,raw,expected,owner)
    rendered=current(r,ROOT/raw.name)
    stage=r.encode(['staging',owner,expected,raw.name,rendered])
    require(rendered and r.read(r.RUN/'activation',1024)==stage)
    if r.ax6_profile()=='P':
        _,pmode,eff_raw=r.proxy_check_p(tag)
        record=r.encode(['active-p-v1',tag,pmode,r.digest(str(raw).encode()),
                         r.config_hash(raw),r.config_hash(ROOT/raw.name),
                         r.config_hash(),r.digest(eff_raw)])
    else:
        inst=r._observe(None,tag)
        record=receipt(r,inst,raw)
    require(matching(r,raw,expected,owner)==h and current(r,ROOT/raw.name)==rendered
            and r.read(r.RUN/'activation',1024)==stage)
    if h:
        require(tag!=h['tag'] and h['next']==rendered)
    require_clock()
    put(r.RUN/'activation',record)
    if h:
        clear()


def fetch(r,dst):
    # A pipe carries all sensitive values. Disable user curlrc, redirects
    # carrying custom headers, URL globbing, ambient proxies and weak TLS.
    import sys,subprocess
    directory(dst.parent)
    require(re.fullmatch(r'/tmp/ax6-openclash-sub[.][a-zA-Z0-9]{6}/stage[.]yaml',str(dst)))
    require(stat.S_IMODE(dst.parent.stat().st_mode)==0o700)
    import oc_temp
    oc_temp.sweep(r,dst.parent,6)
    data=sys.stdin.buffer.read(24577)
    require(len(data)<=24576)
    request(dst,data,False,hold=6)


def endpoint(uri):
    require(re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?(?:[/?][!-~]*)?',uri)
            and len(uri)<=16384 and '#' not in uri)


def request(dst,data,metadata,*,hold=None):
    require_clock()
    import subprocess
    uri,ua,lines=data.decode().split('\0')
    endpoint(uri)
    require(re.fullmatch('[ -~]{1,256}',ua))
    def quote(v):
        require('"' not in v and chr(92) not in v and 0<len(v)<=16384)
        return '"'+v+'"'
    spec=['url = '+quote(uri),'user-agent = '+quote(ua)]
    seen=set()
    for line in lines.splitlines():
        require(re.fullmatch('[A-Za-z][A-Za-z0-9-]{0,63}:[ -~]{1,1024}',line))
        k=line.split(':')[0].lower()
        require(k not in seen and k not in ('host','content-length','connection','transfer-encoding',
                'proxy-authorization','te','upgrade','expect'))
        seen.add(k)
        spec.append('header = '+quote(line))
    require(len(seen)<=24)
    cmd=['/usr/bin/curl','-q','--silent','--fail','--globoff','--connect-timeout','6',
         '--max-time','25','--proto','=https','--proto-redir','=https','--noproxy','*',
         '--max-filesize',str(LIMIT),'--output',str(dst),'--write-out','%{http_code}','--config','-']
    if metadata:
        cmd.extend(['--head','--request','GET','--max-time','5'])
    if not seen:
        cmd.extend(['--location','--max-redirs','3'])
    dst.unlink(missing_ok=True)
    result=subprocess.run(cmd,input=('\n'.join(spec)+'\n').encode(),capture_output=True,
                          pass_fds=() if hold is None else (hold,),
                          env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=28)
    require_clock()
    require(result.returncode==0 and result.stdout==b'200')
    if metadata:
        # Select only the last HTTP response. Do not return URLs, cookies,
        # redirect locations, untrusted headers or per-provider secrets.
        headers=safe(dst,65536).replace(b'\r\n',b'\n').rstrip(b'\n').split(b'\n\n')[-1]
        values=[l.partition(b':')[2].strip() for l in headers.split(b'\n')
                if l.partition(b':')[0].lower()==b'subscription-userinfo']
        require(len(values)==1)
        counters={}
        for field in values[0].decode('ascii').split(';'):
            if not field.strip():
                continue
            k,_,v=field.strip().partition('=')
            require(k in ('total','download','upload','expire') and k not in counters and
                    re.fullmatch('[0-9]{1,18}',v))
            counters[k]=v
        require('total' in counters and ('expire' not in counters or len(counters['expire'])<=10))
        print('subscription-userinfo: '+'; '.join(k+'='+v for k,v in counters.items()))
        print('http_code=200')
    else:
        require(safe(dst))
