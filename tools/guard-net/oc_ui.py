# SPDX-License-Identifier: GPL-2.0-only
"""Small, closed set of operations for the local LuCI front end."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import oc_temp
import oc_tx as tx
from oc_tx import require, RAW, ROOT

ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C.UTF-8'}
CONF=Path('/etc/config/openclash')
SUBS='openclash_subs'
CHECK='ax6-core-check'


@contextmanager
def exclusive(name):
    p=Path('/tmp/lock')/(name+'.lock')
    fd=os.open(p,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR|os.O_NONBLOCK,0o600)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and not st.st_uid and st.st_nlink==1)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def quiet(*argv,timeout,owner=None,pass_fds=()):
    subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,env=ENV if not owner else dict(ENV,AX6_UI_OWNER=owner),
                   check=True,timeout=timeout,pass_fds=pass_fds)


def stage(base):
    require(re.fullmatch('/tmp/ax6-oc-ui[.][a-zA-Z0-9]{8}',str(base)))
    tx.directory(base)
    require(stat.S_IMODE(base.stat().st_mode)==0o700)
    return base/'input'


def upload(r,base,kind,leaf):
    require(kind in ('config','proxy-provider','rule-provider'))
    require(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}[.]ya?ml',leaf))
    parent=ROOT/kind.replace('-','_')
    dst=parent/leaf
    tx.directory(ROOT)
    tx.directory(parent)
    src=stage(base)
    body=tx.safe(src)
    require(stat.S_IMODE(src.stat().st_mode)==0o600)
    with exclusive(SUBS):
        if kind=='config':
            with exclusive(CHECK) as check_fd:
                try:
                    quiet('/usr/bin/ruby','/usr/share/openclash/ax6-stage.rb',
                          'subscription',str(src),timeout=12,pass_fds=(check_fd,))
                    quiet('/usr/libexec/ax6-guard-exec','check',timeout=20)
                finally:
                    Path('/tmp/ax6-openclash/check.yaml').unlink(missing_ok=True)
        else:
            quiet('/usr/bin/ruby','/usr/share/openclash/ax6-stage.rb',kind,str(src),timeout=12)
        require(tx.safe(src)==body)
        with r.lock('oc-journal'):
            if tx.present(dst) and tx.safe(dst)==body:
                return
            require(not tx.header(r) and not tx.selection(r))
            r.event('subscription')
            if kind!='config':
                tx.put(dst,body)
                return
            owner=tx.owner_id(r,os.getpid())
            try:
                need='2' if tx.selected(r)==str(dst) else '0'
                tx.publish_data(r,body,dst,need,owner)
                if need=='2':
                    tx.defer(r,owner)
            except Exception:
                tx.recover(r,owner)
                raise


def flags(r):
    require(not r.run('uci','-q','changes','openclash').strip())
    try:
        enabled=r.run('uci','-q','get','openclash.config.enable').decode().strip()
    except subprocess.CalledProcessError:
        enabled=''
    require(enabled in ('','0','1'))
    return {'enable':enabled,'config_path':tx.selected(r)}


def render(r,prior,edits):
    require(edits and edits.keys()<={'enable','config_path'})
    # uci -P suppresses commit even with rc=0 on this target. Render
    # with -t and a one-use package name, so the default change directory
    # cannot contribute deltas for the real openclash package.
    with oc_temp.workspace(r,'ax6_uci_') as (td,hold):
        name=Path(td).name
        candidate=Path(td)/name
        tx.put(candidate,prior)
        save=Path(td)/'changes'
        save.mkdir(mode=0o700)
        args=('uci','-q','-c',td,'-t',str(save))
        for k in ('config_path','enable'):
            if k not in edits:
                continue
            opt=name+'.config.'+k
            if edits[k]:
                r.run(*args,'set',opt+'='+edits[k],pass_fds=(hold,))
            else:
                r.run(*args,'delete',opt,pass_fds=(hold,))
        r.run(*args,'commit',name,timeout=3,pass_fds=(hold,))
        body=tx.safe(candidate)
        require(not r.run(*args,'changes',name,pass_fds=(hold,)).strip())
        return body


def commit(r,before,after):
    # Never include a pending CBI edit as part of startup.
    require(flags(r)==before)
    if before==after:
        return
    prior=tx.safe(CONF)
    diff={k:v for k,v in after.items() if before[k]!=v}
    body=render(r,prior,diff)
    require(body!=prior and flags(r)==before and tx.safe(CONF)==prior)
    tx.preserve_flags(r,prior,body,diff)
    require(flags(r)==before and tx.safe(CONF)==prior)
    tx.put(CONF,body)
    require(flags(r)==after)


def instances(r,name):
    obj=json.loads(r.run('/bin/ubus','-t','1','call','service','list',json.dumps({'name':name})))
    require(isinstance(obj,dict) and set(obj)<={name})
    table=obj.get(name,{}).get('instances',{})
    require(isinstance(table,dict) and set(table)<={name})
    return table


def stopped(r):
    require(not instances(r,'openclash'))
    require(not instances(r,'ax6-guard-resolver'))
    # This service deliberately keeps the watchdog's cgroup while
    # stopping it via TERM. A retained *stopped* record is legitimate.
    rows=instances(r,'openclash-watchdog')
    if rows:
        row=rows['openclash-watchdog']
        require(row.get('running') is False and type(row.get('exit_code')) is int
                and not row.get('respawn'))


def finish(r,change):
    require(tx.selection(r)==change)
    tx.SELECTION.unlink()
    tx.syncdir(tx.STATE)


def recover_stop(r):
    # Explicit stop is the only recovery of an interrupted UI selection.
    # A subsequent boot/start, cron job or unrelated subscription cannot
    # adopt a selection made by a dead controller.
    with r.lock('oc-journal'):
        h=tx.selection(r)
        require(h and (h['boot']!=tx.BOOT.read_text().strip() or not tx.owner_valid(r,h['owner'])))
    r.event('subscription')
    quiet('/etc/init.d/openclash','stop',timeout=45)
    tx.wait(lambda:stopped(r))
    with exclusive(SUBS),r.lock('oc-journal'):
        stopped(r)
        require(tx.selection(r)==h)
        seen=flags(r)
        require(seen in (h['old'],h['new'],dict(h['old'],enable='0'),dict(h['new'],enable='0')))
        commit(r,seen,dict(h['old'],enable='0'))
        finish(r,h)


def control(r,action,leaf):
    require(action in ('start','restart','stop','switch','select'))
    if tx.present(tx.SELECTION):
        require(action=='stop')
        return recover_stop(r)
    change=None
    with exclusive(SUBS),r.lock('oc-journal'):
        old=flags(r)
        if old['config_path'] and action!='stop':
            tx.name_ok(Path(old['config_path']))
            require(str(Path(old['config_path']))==old['config_path'])
        new=old.copy()
        if action!='stop':
            if leaf!='-':
                dst=RAW/leaf
                tx.name_ok(dst)
                require(leaf==dst.name and tx.safe(dst))
                new['config_path']=str(dst)
            else:
                require(action not in ('select','switch') and new['config_path'])
                tx.name_ok(Path(new['config_path']))
            h=tx.header(r)
            if h:
                require(h['owner']=='deferred' and new['config_path']==old['config_path'])
                tx.staged(r,h)
        if action!='select':
            new['enable']='0' if action=='stop' else '1'
        prior=instances(r,'openclash')
        if action=='select' and prior and old['config_path']!=new['config_path']:
            require(old['enable']=='1')
            action='switch'
        r.event('subscription')
        if old!=new and action not in ('select','stop'):
            tx.STATE.mkdir(0o700,exist_ok=True)
            tx.directory(tx.STATE)
            require(stat.S_IMODE(tx.STATE.stat().st_mode)==0o700)
            tx.syncdir(RAW)
            change=dict(old=old,new=new,boot=tx.BOOT.read_text().strip(),
                        owner=tx.owner_id(r,os.getpid()))
            tx.put(tx.SELECTION,r.encode(change))
        commit(r,old,new)
    if action=='select':
        return
    try:
        # Release the subscription lock for a synchronous missing-profile
        # bootstrap. procd serializes service calls and the journal fences
        # publications by process and generation.
        op='stop' if action=='stop' else ('restart' if prior else 'start')
        quiet('/etc/init.d/openclash',op,timeout=115,owner=change['owner'] if change else None)
        if action=='stop':
            tx.wait(lambda:stopped(r))
        else:
            tag=r.service('openclash')['env']['AX6_CORE_TX']
            before=prior.get('openclash',{}).get('env',{}).get('AX6_CORE_TX')
            require(tag and tag!=before)
            tx.wait(lambda:require(r._observe(None,tag).valid()))
        with r.lock('oc-journal'):
            require(flags(r)==new)
            if change:
                require(not tx.header(r) and r.service('openclash')['env']['AX6_CORE_TX']==tag)
                finish(r,change)
    except Exception:
        r.event('subscription')
        if change:
            # Preserve a later stop, operator edits, or a newer generation.
            with exclusive(SUBS),r.lock('oc-journal'):
                rows=instances(r,'openclash')
                if flags(r)==new and (not rows or rows==prior):
                    require(tx.selection(r)==change)
                    commit(r,new,old)
                    finish(r,change)
        raise


def maintain(r,kind,leaf,new=None,*,create=False):
    # Never rename/remove a selected, live, or pending profile. A render
    # is private and regenerable. It never becomes a new input file.
    require(kind in ('config','proxy-provider','rule-provider'))
    parent=ROOT/kind.replace('-','_')
    tx.directory(ROOT)
    tx.directory(parent)
    src=parent/leaf
    for item in (leaf,new):
        if item is not None:
            require(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}[.]ya?ml',item))
    with exclusive(SUBS),r.lock('oc-journal'):
        require(not tx.header(r) and not tx.selection(r))
        choice=flags(r)['config_path']
        require(str(src)!=choice)
        if create:
            # An editor draft must not replace even an empty existing file.
            fd=os.open(src,os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW|os.O_WRONLY,0o600)
            with os.fdopen(fd,'wb') as f:
                f.write(b'# draft - requires validation before use\n')
                f.flush()
                os.fsync(f.fileno())
            tx.syncdir(parent)
            return
        require(tx.safe(src))
        if new is not None:
            dst=parent/new
            require(not tx.present(dst) and str(dst)!=choice)
        if kind=='config':
            target=ROOT/leaf
            if tx.present(target):
                require(tx.safe(target))
        r.event('subscription')
        if new is None:
            src.unlink()
        else:
            os.rename(src,dst)
        tx.syncdir(parent)
        if kind=='config' and tx.present(target):
            target.unlink()
            tx.syncdir(ROOT)


def main(r,args,*,scratch_fd=None):
    if args[0]=='oc-info' and len(args)==2:
        base=Path(args[1])
        src=stage(base)
        require(stat.S_IMODE(src.stat().st_mode)==0o600)
        try:
            tx.request(base/'headers',tx.safe(src,24576),True,hold=scratch_fd)
        finally:
            (base/'headers').unlink(missing_ok=True)
        return
    with r.lock('oc-ui'):
        if args[0]=='oc-refresh' and len(args)==3:
            name,mode=args[1:]
            require(mode in ('apply','defer') and
                    (name=='-' or re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,132}',name)))
            require(not tx.selection(r))
            fields=[] if name=='-' else [name]
            if mode=='defer':
                require(fields)
                fields.append('norestart')
            # A CGI or RPC context can have unrelated descriptors (notably
            # FD 5) and ambient UCI overrides. Never inherit either into
            # the job registry. Keep the worker's own class fence intact.
            flags(r)
            quiet('/usr/share/openclash/openclash.sh',*fields,timeout=240 if name=='-' else 125)
            return
        if args[0]=='oc-subscribe' and len(args)==2:
            import oc_subscription
            return oc_subscription.fetch(r,Path(args[1]))
        if args[0]=='oc-create' and len(args)==3:
            return maintain(r,args[1],args[2],create=True)
        if args[0]=='oc-remove' and len(args)==2:
            return maintain(r,'config',args[1])
        if args[0]=='oc-rename' and len(args)==4:
            return maintain(r,*args[1:])
        if args[0]=='oc-control' and len(args)==3:
            control(r,args[1],args[2])
        elif args[0]=='oc-upload' and len(args)==4:
            upload(r,Path(args[1]),args[2],args[3])
        else:
            raise ValueError('unsupported control')
