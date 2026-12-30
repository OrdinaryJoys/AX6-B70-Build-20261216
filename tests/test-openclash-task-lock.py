#!/usr/bin/env python3
"""Behavioral tests for the generated worker library, never run an actual updater."""
import fcntl
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parents[1] / '.github/scripts'
TASK = SCRIPTS / 'inject-openclash-task-lock.py'
SUB = SCRIPTS / 'inject-openclash-subscription.py'
SHELL = shlex.split(os.environ.get('AX6_TEST_SHELL', '/bin/sh'))
PROC = Path('/proc/sys/kernel/random/boot_id').is_file()
checked = []


def need(ok, label):
    if not ok:
        raise RuntimeError(label)
    checked.append(label)


def invoke(name, good=True):
    x = sp.run([sys.executable, '-B', TASK, name, work], capture_output=True, text=True)
    if (x.returncode == 0) != good:
        raise RuntimeError((name, x.stderr[-600:]))


def input_case():
    for f in ('openclash', 'openclash_ps', 'openclash_update', 'openclash_core',
              'openclash_chnroute', 'openclash_geo', 'openclash_lgbm'):
        shutil.copyfile(Path(sys.argv[1])/(f+'.sh'), work/(f+'.sh'))
    sub = work/'openclash.sh'
    invoke('apply', False)
    sp.run([sys.executable,'-B',SUB,'apply',sub],check=True)
    broken = work/'openclash_geo.sh'
    orig = broken.read_bytes()
    broken.write_bytes(orig+b'\n')
    saved = {f:f.read_bytes() for f in work.iterdir()}
    invoke('apply', False)
    need(saved == {f:f.read_bytes() for f in work.iterdir()}, 'drift before any write')
    broken.write_bytes(orig)
    invoke('apply')
    final = {f:f.read_bytes() for f in work.iterdir()}
    invoke('apply')
    invoke('check')
    need(final == {f:f.read_bytes() for f in work.iterdir()}, 'idempotent')
    broken.write_bytes(orig)
    invoke('check', False)
    invoke('apply', False)
    need(broken.read_bytes()==orig, 'reject mixed generation')
    broken.write_bytes(final[broken])
    for f in work.iterdir():
        if f.name in ('openclash_ps.sh','openclash.sh','openclash_update.sh'):
            continue
        text=f.read_text()
        need('ax6_job_begin' in text and '|| exit 1' in text and 'dec_job_counter_and_restart' in text
             and 'flock -' not in text and 'del_lock' not in text,'admission '+f.name)
    update=(work/'openclash_update.sh').read_text()
    need(update==(SCRIPTS/'ax6-openclash-update-entry.sh').read_text() and
         'exec /usr/libexec/ax6-openclash-transaction apply' in update and
         all(k not in update for k in ['rm -f','apk add','opkg install','/tmp/openclash_update.sh']),
         'replace entire launcher, preserve package manager locks')
    for name in ['geo','chnroute','lgbm']:
        text=(work/('openclash_'+name+'.sh')).read_text()
        need('ax6_job_data ' in text and 'rm -rf "/etc/openclash/' not in text,
             'checked data publication '+name)
    need('ax6_job_swap ' in (work/'openclash_core.sh').read_text() and
         'ax6_job_swap ' in (work/'openclash.sh').read_text(), 'checked core and configuration publication')


def project():
    s = (work/'openclash_ps.sh').read_text()
    s = s[s.index('# AX6 job leases'):]
    if not PROC:
        # macOS host can test real flock but not Linux /proc identities.
        (root/'boot').write_text('c7045167-2dd7-478b-9fc0-c42db6ee53aa\n')
        s = s.replace('/proc/sys/kernel/random/boot_id', '"$D"/boot')
        s = s.replace("IFS=' ' read -r AX6_JOB_SELF _ < /proc/self/stat",
                      "AX6_JOB_SELF=${BASHPID:-$$}")
        s = s[:s.index('ax6_job_alive()')] + '''ax6_job_alive() {
   kill -0 "$1" 2>/dev/null || return 1
   AX6_JOB_TICKS=100
}
''' + s[s.index('ax6_job_valid_class()'):]
    s = s.replace('/var/run/ax6-openclash-jobs', '"$D"/db').replace('/tmp/ax6-openclash-stop.token','"$D"/stop')
    s = s.replace('/etc/ax6-openclash-transaction/state','"$D"/transaction')
    s = s.replace('/etc/init.d/openclash', '"$D"/mock')
    s = s.replace('/tmp/etc/openclash', '"$D"/small')
    if '/etc/' in s or '/var/run/' in s or '/tmp/ax6' in s:
        raise RuntimeError('unprojected service path')
    s += r'''
uci() { [ "$*" = '-q get openclash.config.enable' ] || exit 2; echo "${ENABLED:-1}"; }
unify_ps_prevent() { echo "${BUSY:-0}"; }
pidof() { [ "${RUNNING:-1}" = 1 ] && echo "${PIDS:-123}"; }
ubus() { [ "$1 $2 $3 $4 $5 $6" = '-t 2 call service list {"name":"openclash"}' ] && echo mocked; }
jsonfilter() { read -r doc && [ "$doc" = mocked ] && printf 'true\n%s\n' "${PROCD_PID:-123}"; }
'''
    (root/'lib').write_text(s)
    (root/'mock').write_text('''#!/bin/sh
# ax6_job_stop_matches || return 1
[ "$1" = restart ] || exit 2
for fd in 5 6 8 889 1000; do [ ! -e /proc/$$/fd/$fd ] || exit 5; done
( flock -n 5 ) 5>>"$D/db/lock" || exit 6
echo "$AX6_JOB_STOP_EXPECTED" >>"$D/events"
if [ "${FREEZE:-0}" = 1 ]; then
    touch "$D/sending"
    while [ ! -f "$D/release" ]; do sleep 0.04; done
fi
exit "${RESTART_RC:-0}"
''')
    (root/'mock').chmod(0o700)


def cmd(text, shell=None, wait=True, rc=0, **props):
    env={'D':str(root),'PATH':os.environ['PATH'],'LC_ALL':'C',**props}
    p=sp.Popen((shell or ['bash'])+['-c', '. "$D/lib"\n'+text],env=env,text=True,
               stdout=sp.PIPE,stderr=sp.PIPE,start_new_session=True)
    if wait:
        complete(p,rc)
    return p


def complete(p,rc=0):
    out,err=p.communicate(timeout=12)
    if p.returncode!=rc:
        raise RuntimeError((p.args,p.returncode,rc,out,err))


def state():
    lines=(root/'db/state').read_text().splitlines()
    if lines[-1]!='end':raise RuntimeError('partial lease table')
    return (lines[0].split()[2],len(lines)-2)


def events():
    return (root/'events').read_text().splitlines() if (root/'events').exists() else []


def await_path(path, p):
    limit=time.monotonic()+6
    while time.monotonic()<limit and p.poll() is None:
        if path.exists():return
        time.sleep(.01)
    if p.poll() is None:p.kill()
    raise RuntimeError((str(path),p.communicate()))


def process_edges():
    if not PROC:
        return
    # Keep a real zombie uncollected until the lease check has run.
    db=root/'db/state'
    valid=db.read_text()
    child=sp.Popen(['sleep','60'])
    try:
        stat=Path(f'/proc/{child.pid}/stat')
        child.kill()
        deadline=time.monotonic()+2
        while True:
            fields=stat.read_text().rsplit(') ',1)[-1].split()
            if fields[0]=='Z':
                break
            if time.monotonic()>deadline:
                raise RuntimeError('zombie fixture')
            time.sleep(.01)
        db.write_text(valid.replace('\nend\n',f'\n{child.pid} {fields[19]} core\nend\n'))
        cmd('inc_job_counter core && dec_job_counter_and_restart 0',shell=SHELL)
        need(state()==('idle',0),'matching zombie reaped')
    finally:
        child.wait()
    cmd('printf "name ) with )\\n" > /proc/self/comm || exit 8; inc_job_counter core',shell=SHELL,rc=1)
    need(state()==('idle',0),'multiline comm rejected')
    cmd('printf "name ) with )" > /proc/self/comm || exit 8; inc_job_counter core && dec_job_counter_and_restart 0',shell=SHELL)
    need(state()==('idle',0),'comm spaces and parentheses')
    # A procfs read failure must not allow a concurrent same-class worker.
    db.write_text(valid.replace('\nend\n',f'\n{os.getpid()} 100 core\nend\n'))
    saved=db.read_text()
    cmd('eval "$(declare -f ax6_job_alive | sed \'1s/ax6_job_alive/original_alive/\')"; '
        'ax6_job_alive() { [ "$1" != "$TEST_PID" ] || return 2; original_alive "$@"; }; '
        'inc_job_counter core',TEST_PID=str(os.getpid()),rc=1)
    need(db.read_text()==saved,'unknown PID read status preserved')
    db.write_text(valid)


def subscription_handoff():
    # Run the actual subscription lock, entry and EXIT handler with the
    # actual job registry. Never execute downloads or the UCI config loop.
    s=(work/'openclash.sh').read_text()
    start=s[s.index('exec 1000>&-'):s.index('LOGTIME=')]
    start=start.replace('/tmp/lock/openclash_subs.lock','$D/sub.lock')
    start+='restart=0\nax6_sub_restore=0\nax6_sub_abort=0\nax6_sub_stage=\nax6_sub_dir=\n'
    start+=s[s.index('ax6_sub_unwind()'):s.index('ax6_sub_publish()')]
    start+=s[s.index('ax6_sub_exit()'):s.index('ax6_sub_paused()')]
    start+=s[s.index('inc_job_counter || exit 1'):s.index('ax6_sub_dir=$(mktemp')]
    end=s[s.rindex('} 889>&-'):]
    if any(path in start+end for path in ('/tmp/', '/etc/', '/var/run/')):
        raise RuntimeError('unprojected subscription path')
    before=len(events())
    # The other worker requests a restart and the subscription drains it.
    holder=cmd(start+'touch "$D/sub"; while [ ! -f "$D/end-sub" ]; do sleep .02; done; exit 0\n'+end,wait=False)
    await_path(root/'sub',holder)
    try:
        cmd(start+'exit 75\n'+end,rc=1)
        cmd('ax6_job_begin core && dec_job_counter_and_restart 1')
        need(state()==('pending',1) and len(events())==before,'subscription defers peer request')
    finally:
        (root/'end-sub').touch()
        complete(holder)
    need(state()==('idle',0) and len(events())==before+1,'subscription drains peer restart')
    cmd(start+'restart=1; kill -TERM $$; exit 77\n'+end,rc=1)
    need(state()==('idle',0) and len(events())==before+1,'aborted subscription releases without restart')
    cmd(start+'restart=1; exit 0\n'+end,RESTART_RC='42',rc=1)
    need(state()==('hold',0) and len(events())==before+2,'subscription reports failed dispatch')
    cmd(start+'restart=1; exit 0\n'+end)
    need(state()==('idle',0) and len(events())==before+3,'fresh subscription dispatch after failure')


def recover_tests():
    db=root/'db/state'
    prior=len(events())
    # An idle tick must never create/rewrite registry files or spawn a job.
    idle=db.read_bytes()
    inode=db.stat().st_ino
    cmd('! ax6_job_due && ax6_job_recover',shell=SHELL)
    need(state()==('idle',0) and db.stat().st_ino==inode,'ignore idle ticks')
    once='ax6_job_begin core || exit 3; dec_job_counter_and_restart 1'
    tick='ax6_job_due && ax6_job_recover'
    cmd(once,BUSY='1')
    busy=db.read_text()
    need(state()==('pending',0) and busy.splitlines()[0].endswith(' 1'),'first deferred attempt')
    cmd(tick,BUSY='1',shell=SHELL)
    need(state()==('pending',0) and db.read_text().splitlines()[0].endswith(' 2'),'distinct watcher budget')
    cmd(tick,shell=SHELL)
    need(state()==('idle',0) and len(events())==prior+1,'autonomous drain without new task')
    cmd(once,BUSY='1')
    for n in (2,3,4):
        cmd(tick,BUSY='1',shell=SHELL,rc=int(n==4))
    cmd('! ax6_job_due')
    cmd('ax6_job_recover')
    need(state()==('hold',0) and len(events())==prior+1,'budget exhausted, no repeat')
    cmd(once)
    need(state()==('idle',0) and len(events())==prior+2,'new verified request after hold')
    cmd(once,BUSY='1')
    (root/'stop').write_text('324 567\n')
    cmd(tick,shell=SHELL)
    need(state()==('idle',0) and len(events())==prior+2,'new stop cancels autonomously')
    cmd(once,BUSY='1')
    flag=root/'transaction'
    for broken in (True,False):
        if broken:flag.symlink_to('missing')
        else:flag.write_text('prepared\n')
        saved=db.read_bytes()
        cmd('inc_job_counter',shell=SHELL,rc=1)
        cmd(tick,shell=SHELL,rc=1)
        need(db.read_bytes()==saved and len(events())==prior+2,'guard upgrade '+str(broken))
        flag.unlink()
    cmd('inc_job_counter; touch "$D/transaction"; dec_job_counter_and_restart 1')
    need(state()==('pending',0) and len(events())==prior+2,'release despite upgrade')
    flag.unlink()
    cmd(tick)
    need(len(events())==prior+3,'upgrade ended')
    cmd('inc_job_counter; ax6_job_dispatch() { touch "$D/transaction"; AX6_JOB_RESULT=hold; return 1; }; '
        'dec_job_counter_and_restart 1',rc=1)
    need(state()==('hold',0),'ack even with upgrade')
    flag.unlink()
    for bad in (busy.replace('ax6-v2','ax6-v1'),busy.replace(' 1\n',' 4\n'),
                busy.replace(' 1\n',' 02\n'),busy.replace('pending','idle')):
        db.write_text(bad)
        cmd('ax6_job_recover',rc=1)
        need(db.read_text()==bad,'reject damaged budget')
    db.write_bytes(idle)
    # Long-lived descendants hold only the per-class fence. No kill or
    # access to unrelated processes is needed to release it.
    holder=cmd('ax6_job_begin core || exit 3; '
               'sh -c \'touch "$D/live"; while [ ! -e "$D/bye" ]; do sleep 0.02; done\' '
               '</dev/null >/dev/null 2>&1 & wait',wait=False)
    await_path(root/'live',holder)
    try:
        cmd('ax6_job_begin geoip && dec_job_counter_and_restart 1')
        holder.kill()
        complete(holder,-signal.SIGKILL)
        cmd(tick,shell=SHELL)
        cmd('inc_job_counter core',rc=1)
        need(state()==('pending',1) and len(events())==prior+3,'orphan helper fences stale class')
    finally:
        (root/'bye').touch()
    deadline=time.monotonic()+3
    while state()!=('idle',0) and time.monotonic()<deadline:
        time.sleep(.03)
        cmd(tick,shell=SHELL)
    need(state()==('idle',0) and len(events())==prior+4,'drain only after descendant exit')
    if not PROC:return
    # Sending crash, repeated ticks and two simultaneous recovery callers.
    for name in ['sending','release']:(root/name).unlink(missing_ok=True)
    cmd(once,BUSY='1')
    first=cmd(tick,FREEZE='1',wait=False)
    await_path(root/'sending',first)
    try:
        cmd(tick,shell=SHELL)
        need(state()==('sending',0) and len(events())==prior+5,'one recovery sender')
    finally:
        os.killpg(first.pid,signal.SIGKILL)
        complete(first,-signal.SIGKILL)
    cmd(tick,rc=1)
    cmd('! ax6_job_due')
    need(state()==('hold',0) and len(events())==prior+5,'lost sender held')
    cmd(once)
    need(state()==('idle',0) and len(events())==prior+6,'fresh restart after lost sender')
    src=root/'src'
    dest=root/'dest'
    src.write_text('new\n')
    dest.write_text('old\n')
    put='ax6_job_data "$D/src" "$D/dest" 1'
    cmd('ax6_job_begin geo; cp() { return 1; }; '+put+' || exit 1',rc=1)
    need(dest.read_text()=='old\n' and state()==('idle',0),'failed copy preserves old data')
    small=root/'small'
    small.mkdir()
    destination=small/'geo'
    destination.write_text('old\n')
    linked=src.stat().st_ino
    smallput='ax6_job_data "$D/src" "$D/small/geo" 0'
    cmd('ax6_job_begin geo; cp() { return 1; }; '+smallput+' || exit 1; dec_job_counter_and_restart 0')
    need(destination.stat().st_ino==linked and not src.exists() and state()==('idle',0),'same-mount small-flash transfer')
    src.write_text('new\n')
    cmd('ax6_job_begin geo; ln() { rm -f "$3"; return 1; }; '+smallput+' || exit 1; dec_job_counter_and_restart 0')
    need(destination.read_bytes()==src.read_bytes() and not list(small.glob('.ax6-data.*')), 'verified copy after unavailable link')
    cmd('ax6_job_begin geo; mv() { [ "$3" != "$D/dest" ] || return 1; command mv "$@"; }; '+put+' || exit 1',rc=1)
    need(dest.read_text()=='old\n' and state()==('idle',0),'rejected move cancels marker')
    cmd('ax6_job_begin geo; echo "325 532" > "$D/stop"; '+put+' || exit 1',rc=1)
    need(dest.read_text()=='old\n' and state()==('idle',0),'stop before publication')
    cmd('ax6_job_begin geo; mv() { command mv "$@" && { [ "$3" != "$D/dest" ] || kill -KILL $$; }; }; '
        +put+' || exit 1',rc=-signal.SIGKILL)
    cmd(tick,rc=1)
    need(dest.read_text()=='new\n' and state()==('hold',0) and len(events())==prior+6,'unconfirmed rename held')
    cmd('ax6_job_begin geo; '+put+' || exit 1; kill -KILL $$',rc=-signal.SIGKILL)
    need(state()==('pending',1),'confirmed rename persisted despite SIGKILL')
    cmd(tick,shell=SHELL)
    need(state()==('idle',0) and len(events())==prior+7,'confirmed orphan resumed once')
    cmd('ax6_job_begin geo; '+put+' || exit 1; exit 42',rc=1)
    need(state()==('hold',0) and len(events())==prior+7,'failed later step held')
    cmd('ax6_job_begin geo; '+put+' || exit 1; dec_job_counter_and_restart 1')
    need(state()==('idle',0) and len(events())==prior+8,'verified promotion and cleanup')


def run():
    once='inc_job_counter || exit 3; dec_job_counter_and_restart '
    cmd(once+'0',shell=SHELL)
    need(state()==('idle',0) and not events(), 'ash library and no-op')
    inode=(root/'db/lock').stat().st_ino
    cmd(once+'1',shell=SHELL)
    need(state()==('idle',0) and events()==['absent'],'checked unlocked dispatch')
    cmd(once+'1',ENABLED='0')
    cmd(once+'1',RUNNING='0')
    need(state()==('idle',0) and len(events())==1,'disabled and stopped')
    cmd('inc_job_counter || exit 3; echo "120 78" > "$D/stop"; dec_job_counter_and_restart 1')
    need(state()==('idle',0) and len(events())==1,'stop supersedes live requests')
    cmd(once+'1',BUSY='1')
    need(state()==('pending',0) and len(events())==1,'active init defers')
    cmd(once+'0')
    need(events()==['absent','120 78'] and state()==('idle',0),'drain pending once')
    cmd(once+'1',BUSY='1')
    (root/'stop').write_text('140 81\n')
    cmd(once+'0')
    need(state()==('idle',0) and len(events())==2,'supersede pending')
    cmd(once+'1',RESTART_RC='42',rc=1)
    need(state()==('hold',0) and len(events())==3,'failed restart retained')
    cmd(once+'0')
    need(state()==('hold',0) and len(events())==3,'no blind retry')
    cmd(once+'1')
    need(state()==('idle',0) and len(events())==4,'new request after failure')
    cmd('dec_job_counter_and_restart 0',rc=1)
    cmd('inc_job_counter && ! inc_job_counter && dec_job_counter_and_restart 0 && ! dec_job_counter_and_restart 1')
    cmd('inc_job_counter && ! (dec_job_counter_and_restart 1) && dec_job_counter_and_restart 0')
    need(state()==('idle',0) and len(events())==4, 'owner and duplicate checks')
    cmd('ax6_job_begin core || exit 3; exit 37',rc=37)
    need(state()==('idle',0),'early exit release')
    cmd('ax6_job_begin install',shell=SHELL,rc=1)
    need(state()==('idle',0),'reject orphan installer')
    for sig in ('TERM','INT','HUP'):
        cmd('ax6_job_begin core || exit 3; kill -'+sig+' $$; exit 4',rc=1)
        need(state()==('idle',0),'signal '+sig)
    first=cmd('ax6_job_begin geo || exit 3; touch "$D/active"; while :; do sleep 0.02; done',wait=False)
    await_path(root/'active',first)
    try:
        cmd('inc_job_counter geo',rc=1)
        cmd('inc_job_counter geosite',rc=1)
        need(state()==('idle',1),'exclude same and all-geo')
        cmd(once+'1')
        need(state()==('pending',1) and len(events())==4,'remaining owner defers')
    finally:
        os.killpg(first.pid,signal.SIGKILL)
        complete(first,-signal.SIGKILL)
    cmd('ax6_job_begin geo && dec_job_counter_and_restart 0')
    need(state()==('idle',0) and len(events())==5, 'kill -9 reclaim then restart once')
    names=['sub','geoip','geosite','ipdb','geoasn','core','lgbm','chnroute']
    children=[cmd('ax6_job_begin "$CLASS" || exit 3; touch "$D/ready.$CLASS"; '
                 'while [ ! -f "$D/go" ]; do sleep 0.02; done; dec_job_counter_and_restart 1',
                 wait=False,CLASS=n) for n in names]
    try:
        for n,p in zip(names,children): await_path(root/('ready.'+n),p)
        need(state()==('idle',len(names)), 'concurrent registrations')
    finally:
        (root/'go').touch()
        for p in children:complete(p)
    need(state()==('idle',0) and len(events())==6,'concurrent close coalesces one restart')
    first=cmd(once+'1',wait=False,FREEZE='1')
    await_path(root/'sending',first)
    try:
        cmd('inc_job_counter',rc=1)
        need(state()==('sending',0) and len(events())==7,'dispatch excludes new producers')
    finally:
        os.killpg(first.pid,signal.SIGKILL)
        complete(first,-signal.SIGKILL)
        (root/'release').touch()
    cmd(once+'0')
    need(state()==('hold',0) and len(events())==7,'uncertain delivery held')
    cmd(once+'1')
    need(state()==('idle',0) and len(events())==8,'new delivery after crash')
    with (root/'db/lock').open('a') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        cmd('sleep() { :; }; inc_job_counter',rc=1)
        need(state()==('idle',0),'bounded contention without write')
    cmd('PATH=/not-a-directory; inc_job_counter',rc=1)
    cmd('flock() { return 2; }; sleep() { :; }; inc_job_counter',rc=1)
    cmd('mv() { return 1; }; inc_job_counter',rc=1)
    need(state()==('idle',0),'no lock, failed lock, failed publication')
    db=root/'db/state'
    valid=db.read_text()
    db.write_text(valid.replace('\nend\n',f'\n{os.getpid()} 999999999999999 core\nend\n'))
    cmd('inc_job_counter core && dec_job_counter_and_restart 0')
    need(state()==('idle',0),'pid reuse')
    for v in ('',valid[:-1],valid+'damage\n','unrecognized\n',valid.replace('idle','nonsense')):
        db.write_text(v)
        cmd('inc_job_counter',rc=1)
        need(db.read_text()==v,'malformed state held')
    db.write_text(valid)
    for old in ('update','install'):
        cmd('inc_job_counter '+old,rc=1)
        db.write_text(valid.replace('\nend\n',f'\n39999999 123 {old}\nend\n'))
        cmd('ax6_job_recover',rc=1)
        need(state()==('hold',0) and len(events())==8,'legacy owner lost '+old)
    header=valid.splitlines()[0].split()
    db.write_text(' '.join(header[:2]+['pending','140:81','1','-'])+'\nend\n')
    cmd('ax6_job_recover',rc=1)
    need(state()==('hold',0) and len(events())==8,'legacy resume refused')
    db.write_text(valid)
    cmd(once+'1',PIDS='123 124',rc=1)
    need(state()==('pending',0) and len(events())==8,'ambiguous process identity')
    cmd(once+'1',PROCD_PID='321',rc=1)
    need(state()==('pending',0) and len(events())==8,'unrelated core cannot resume procd')
    cmd('ubus() { return 2; }; '+once+'1',rc=1)
    need(state()==('pending',0) and len(events())==8,'unknown procd status')
    cmd('pidof() { return 127; }; '+once+'1',rc=1)
    need(state()==('pending',0),'unknown pid status retained')
    (root/'stop').write_text('120 10\n120 19\n')
    cmd('inc_job_counter',rc=1)
    need(state()==('pending',0),'reject malformed stop token')
    (root/'stop').write_text('120 19\n')
    cmd(once+'0')
    if PROC:
        cmd('inc_job_counter && ! (dec_job_counter_and_restart 1) && dec_job_counter_and_restart 0',shell=SHELL)
        need(state()==('idle',0) and len(events())==8,'ash subshell cannot release its parent')
    process_edges()
    subscription_handoff()
    recover_tests()
    old_count=len(events())
    mock=root/'mock'
    mock.write_text(mock.read_text().replace('ax6_job_stop_matches','legacy'))
    cmd(once+'1',rc=1)
    need(state()==('hold',0) and len(events())==old_count,'incompatible init held')
    need((root/'db/lock').stat().st_ino==inode,'lock inode stable')
    print('TASK PASS',len(checked),'checks','Linux procfs' if PROC else 'host proc substitution')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        work=root/'scripts'
        work.mkdir()
        input_case()
        project()
        run()
