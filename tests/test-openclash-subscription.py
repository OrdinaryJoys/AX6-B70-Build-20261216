#!/usr/bin/env python3
"""Subscription and cooperative watchdog tests with child-owned fixtures only."""
import fcntl
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

injector = Path(__file__).resolve().parents[1]/'.github/scripts/inject-openclash-subscription.py'
watchdog = sys.argv[2] if len(sys.argv)>2 else os.getenv('AX6_TEST_WATCHDOG')
guest = Path('/audit-init').is_file() and Path('/target/bin/busybox').is_file()
uuid='2fc49689-e43a-412d-b9f0-a7177bcb1d3b'
record=f'v1:{uuid}:22:109:absent\n'
fd_probe=r"""
import os,sys,fcntl
from pathlib import Path
for n in sys.argv[1:]:
    f=Path(n)
    with f.open('a') as handle:
        try:fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:pass
        else:raise RuntimeError('parent lost lock '+n)
    if Path('/proc/self/fd').is_dir():
        assert not any(x.resolve()==f.resolve() for x in Path('/proc/self/fd').iterdir()),n
"""
mock=r'''
trace() { printf '%s' "$1" >> events; }
LOG_OUT() { :; }
LOG_ERROR() { :; }
LOG_TIP() { :; }
LOG_INFO() { :; }
uci_get_config() {
   if [ "$1" = enable ] && [ -f stage ] && [ ! -f sent ]; then
      case "$fault" in
         before-restore-term|double-term) touch sent; kill -TERM "$$" ;;
         before-restore-hup) touch sent; kill -HUP "$$" ;;
         before-restore-int) touch sent; kill -INT "$$" ;;
      esac
   fi
   if [ "$fault" = disabled ] && [ "$1" = enable ]; then echo 0; else echo 1; fi
}
pidof() {
    [ ! -f lost ] || return 1
    if [ "$fault" = multiple ]; then echo '22 33'; else echo 22; fi
}
inc_job_counter() {
   [ ! -e /proc/self/fd/889 ] || exit 27
   if [ "$fault" = ok ]; then python3 check.py openclash_subs.lock || exit 36; fi
   trace I
   [ "$fault" != counter ]
}
dec_job_counter_and_restart() {
   [ ! -e /proc/self/fd/889 ] || exit 29
   trace "J$1"
   [ "$fault" != count-exit ]
}
ubus() {
   [ "$1 $2 $3 $4 $5" = '-t 5 call service list' ] || exit 21
   [ "$fault" != ubus ] || return 1
   case "$6" in
      '{"name":"openclash-watchdog"}')
         echo '{"openclash-watchdog":{"instances":{"openclash-watchdog":{"pid":23,"running":true}}}}' ;;
      '{"name":"openclash"}')
         if [ "$fault" = different ]; then
            echo '{"openclash":{"instances":{"openclash":{"pid":24,"running":true}}}}'
         else echo '{"openclash":{"instances":{"openclash":{"pid":22,"running":true}}}}'; fi ;;
      *) exit 22 ;;
   esac
}
jsonfilter() {
   if [ -n "$actual_json" ]; then
      /target/lib/ld-musl-aarch64.so.1 --library-path /target/lib:/target/usr/lib /target/usr/bin/jsonfilter "$@"
      return
   fi
   local reply
   read -r reply || return 1
   case "$2" in
      *.pid) echo "$reply" | sed -n 's/.*"pid":\([0-9]*\).*/\1/p' ;;
      *.running) echo true ;;
      *) return 1 ;;
   esac
}
init_stub() {
   [ "$AX6_SUB_CORE_PID" = 22 ] || exit 28
   if [ "$fault" = term-token ]; then
      [ "$AX6_JOB_STOP_EXPECTED" = '45 90' ] || exit 30
   else
      [ "$AX6_JOB_STOP_EXPECTED" = absent ] || exit 31
   fi
   [ "$1" = reload ] && [ ! -e /proc/self/fd/1000 ] &&
      [ ! -e /proc/self/fd/889 ] && [ ! -e /proc/self/fd/8 ] || exit 23
   if [ "$fault" = ok ]; then python3 check.py openclash_subs.lock openclash_subs.maintenance || exit 32; fi
   case "$2" in
      revert)
         trace V
         [ "$fault" != revert-term ] || kill -TERM "$$"
         [ "$fault" != revert ] ;;
      restore)
         trace R
         [ "$fault" != new-stop ] || echo '44 55' > token
         case "$fault" in restore-term|double-term) kill -TERM "$$";; esac
         [ "$fault" != restore ] ;;
      *) exit 24;;
   esac
}
sleep() { :; }
DOWNLOAD_FILE_CURL() {
   [ ! -e /proc/self/fd/889 ] && [ ! -e /proc/self/fd/8 ] || exit 25
   if [ "$fault" = ok ]; then python3 check.py openclash_subs.lock openclash_subs.maintenance || exit 33; fi
   trace D
   case "$fault" in
      lost) touch lost ;;
      token) echo '45 55' > token ;;
      reused) cp recycled proc/22/stat ;;
      term|term-token) kill -TERM "$$" ;;
      crash) [ "$ram_guest" = 1 ] || exit 90; kill -KILL "$$" ;;
      same) return 2 ;;
      fail) return 1 ;;
   esac
   printf 'new\n' > stage
}
ruby() {
   [ ! -e /proc/self/fd/889 ] || exit 37
   if [ "$fault" = ok ]; then python3 check.py openclash_subs.lock || exit 38; fi
   [ "$fault" != ruby ]
}
cmp() {
   [ "$fault" != compare ] || return 2
   case "$3:$fault" in
      */.ax6-sub.*:pre-move) cp recycled proc/22/stat ;;
      */.ax6-sub.*:write-short) return 1 ;;
      */.ax6-sub.*:commit-term) kill -TERM "$$" ;;
      */.ax6-sub.*:commit-crash) [ "$ram_guest" = 1 ] || exit 91; kill -KILL "$$" ;;
   esac
   command cmp "$@"
}
ax6_job_swap() { mv -f "$1" "$2"; }
mv() { [ "$fault" != move ] || return 3; command mv "$@" && trace M; }
'''
tail=r'''
config_cus_up() { :; }
router_self_proxy=1
CONFIG_FILE=dest CFG_FILE=stage CLASH=./core CONFIG_PATH=dest LOG_FILE=log
case "$fault" in revert|before-restore-*|double-term|watch-missing|busy|write-short|commit-term|pre-move) restart=1 ;; esac
config_download_direct
if [ "$ax6_sub_abort" = 1 ]; then sub_info_get other; fi
exit "$exit_code"
'''

def proc_stat(pid, ticks, state='S'):
    return f"{pid} (fixture ) with spaces) {state} "+'0 '*18+str(ticks)+' 0 0\n'

def init(base):
    base.mkdir()
    (base/'dest').write_text('old\n')
    (base/'check.py').write_text(fd_probe)
    (base/'core').write_text('#!/bin/sh\n[ "$fault" != core ]\n')
    (base/'core').chmod(0o700)
    for pid in [22,23]:
        d=base/'proc'/str(pid)
        d.mkdir(parents=True)
        (d/'stat').write_text(proc_stat(pid,109))
    (base/'boot').write_text(uuid+'\n')
    (base/'recycled').write_text(proc_stat(22,110))
    (base/'openclash_subs.watch').write_text('23:109\n')

def redirect(s):
    return (s.replace('/tmp/lock/','').replace('/tmp/ax6-openclash-stop.token','token')
            .replace('/proc/sys/kernel/random/boot_id','boot').replace('/proc/$1/stat','proc/$1/stat')
            .replace('/tmp/ax6-openclash-sub.XXXXXX','private.XXXXXX')
            .replace('/etc/init.d/openclash reload','init_stub reload')
            .replace('/usr/share/openclash/openclash.sh --ax6-recover','recover_stub --ax6-recover'))

def inject(name, source, kind=''):
    p=Path(temp)/name
    original=Path(source).read_bytes()
    def run(mode,expected):
        r=subprocess.run([sys.executable,injector,mode+kind,p],capture_output=True)
        assert r.returncode==expected,(r.returncode,r.stderr)
    p.write_bytes(original+b'\n')
    run('apply',1)
    p.write_bytes(original)
    run('apply',0)
    run('apply',0)
    run('check',0)
    return p.read_text()

def worker(base, key, recover=False):
    args=['bash','-c',mock+main+tail+'} 889>&-\n','fixture']
    if recover:args.append('--ax6-recover')
    r=subprocess.run(args,cwd=base,timeout=10,env=dict(PATH=os.environ['PATH'],fault=key,
                     actual_json='1' if guest and key in ('ok','different') else '',
                     ram_guest='1' if guest else '0'),capture_output=True,text=True)
    actual=r.returncode,((base/'events').read_text() if (base/'events').is_file() else '')
    if r.returncode>=0 and r.returncode not in (0,1):raise AssertionError((key,actual,r.stderr))
    return actual,r.stderr

def locked(base,name):
    f=(base/name).open('a')
    fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return f

with tempfile.TemporaryDirectory() as temp:
    s=inject('worker','' if len(sys.argv)<2 else sys.argv[1])
    assert all(bad not in s for bad in ['procd_send_signal','change_dns','kill_streaming_unlock','kill -9','service signal'])
    assert 'only_download=1' not in s and 'inc_job_counter || exit 1' in s
    assert 'CFG_FILE="$ax6_sub_dir/stage.yaml"' in s and '/tmp/yaml_sub_status' not in s
    assert s.endswith('\n} 889>&-\n')
    main=redirect(s[s.index('# Use a stable inode.'):s.index('\nconfig_load "openclash"')])
    main=main.replace('sub_info_get()\n{\n   [ "$ax6_sub_abort" = 0 ] || return 1\n','sub_info_get()\n{\n   [ "$ax6_sub_abort" = 0 ] || return 1\n   exit 26\n')
    cases={'ok':(0,'IVDRMJ1'),'same':(0,'IVDRJ0'),'counter':(1,'I'),
           'revert':(1,'IVRJ0'),'revert-term':(1,'IVRJ0'),'count-exit':(1,'IVDRMJ1')}
    for key in ['disabled','watch-missing','watch-reused','watch-stopped','core-zombie','ubus','multiple','different','empty-token','extra-token','bad-token','busy']:
        cases[key]=(1,'IJ0')
    for key in ['lost','token','reused']:cases[key]=(1,'IVDJ0')
    for key in ['write-short','commit-term','new-stop','term','term-token','restore-term','before-restore-term','before-restore-hup',
                'before-restore-int','double-term','restore','fail','move','compare','core','ruby','pre-move']:
        cases[key]=(1,'IVDRJ0')
    for key,expected in sorted(cases.items()):
        base=Path(temp)/key
        init(base)
        if key=='watch-missing':(base/'openclash_subs.watch').unlink()
        if key=='watch-reused':(base/'proc/23/stat').write_text(proc_stat(23,110))
        if key=='watch-stopped':(base/'proc/23/stat').write_text(proc_stat(23,109,'T'))
        if key=='core-zombie':(base/'proc/22/stat').write_text(proc_stat(22,109,'Z'))
        if key=='term-token':(base/'token').write_text('45 90\n')
        if key=='empty-token':(base/'token').touch()
        if key=='extra-token':(base/'token').write_text('45 78\n44 99\n')
        if key=='bad-token':(base/'token').write_text('45 01\n')
        if key=='busy':
            with locked(base,'openclash_subs.maintenance'):
                actual,stderr=worker(base,key)
        else:actual,stderr=worker(base,key)
        assert actual==expected,(key,actual,expected,stderr)
        assert (base/'dest').read_text()==('new\n' if key in ('ok','count-exit') else 'old\n')
        assert not list(base.glob('private.*')) and not list(base.glob('.ax6-sub.*')),(key,'retained workspace')
    with locked(Path(temp),'openclash_subs.lock'):
        actual,stderr=worker(Path(temp),'locked')
        assert actual==(1,''),(actual,stderr)
    print('Subscription PASS',len(cases),'Bash scenarios plus drift, idempotence and lock contention')
    for key in ['orphan','stale-token','stale-boot','stale-core','malformed','recover-fail','recover-busy','crash']:
        if key=='crash' and not guest:continue
        base=Path(temp)/key
        init(base)
        pending=base/'openclash_subs.pending'
        if key=='crash':
            actual,err=worker(base,key)
            assert actual==(-9,'IVD') and pending.read_text()==record,(actual,err)
            (base/'events').unlink()
            # SIGKILL must have released both locks without a CONT signal.
            with locked(base,'openclash_subs.lock'),locked(base,'openclash_subs.maintenance'):pass
        else:pending.write_text(record)
        if key=='stale-token':(base/'token').write_text('55 66\n')
        if key=='stale-boot':(base/'boot').write_text('4'+uuid[1:]+'\n')
        if key=='stale-core':(base/'proc/22/stat').write_text(proc_stat(22,110))
        if key=='malformed':pending.write_text(record+record)
        if key=='recover-busy':
            with locked(base,'openclash_subs.maintenance'):
                actual,err=worker(base,key,True)
                assert actual==(1,'') and pending.exists(),(actual,err)
        expected=(0,'R') if key in ('orphan','crash','recover-busy') else ((1,'R') if key=='recover-fail' else (1,''))
        actual,err=worker(base,'restore' if key=='recover-fail' else 'ok',True)
        assert actual==expected and not pending.exists(),(key,actual,err)
        assert (base/'openclash_subs.pending.failed').exists()==bool(expected[0])
        actual,err=worker(base,'ok',True)
        assert actual==(0,expected[1]),(key,'duplicate recovery',actual,err)
        print('ORPHAN PASS',key)
    if guest:
        base=Path(temp)/'commit-crash'
        init(base)
        actual,err=worker(base,'commit-crash')
        assert actual==(-9,'IVDR') and (base/'dest').read_text()=='old\n',(actual,err)
        assert not (base/'openclash_subs.pending').exists()
        assert len(list(base.glob('.ax6-sub.*')))==1
        print('COMMIT SIGKILL PASS old destination intact, uncommitted hidden file retained')
    if watchdog:
        wd=inject('watchdog',watchdog,'-watchdog')
        assert '# AX6 PF-04 R1' in wd and wd.count(' --ax6-recover')==1
        selected=redirect(wd[wd.index('ax6_sub_gate='):wd.index('\nax6_watchdog_tick()\n')])
        selected+=r'''
LOG_WATCHDOG() { :; }
ax6_job_due() { [ -f jobs ]; }
ax6_watchdog_launch() {
   case "$1" in
      recover) echo K >> events ;;
      jobs) [ ! -e /proc/self/fd/8 ] || exit 41; echo J >> events ;;
      *) exit 40 ;;
   esac
}
ax6_watchdog_tick() {
   [ ! -e /proc/self/fd/8 ] || exit 22
   python3 check.py openclash_subs.maintenance || exit 34
   echo T >> events
   if [ -e /audit-init ] && [ -f term ]; then kill -TERM "$$"; fi
}
ax6_watchdog_select() { [ ! -e /proc/self/fd/8 ] || exit 23; python3 check.py openclash_subs.maintenance || exit 35; echo S >> events; }
mkdir -p "proc/$$"
printf '%s (wd) S ' "$$" >"proc/$$/stat"
i=0; while [ "$i" -lt 18 ]; do printf '0 ' >>"proc/$$/stat"; i=$((i+1)); done
echo '301 2' >>"proc/$$/stat"
ax6_watchdog_prepare || exit 25
ax6_watchdog_maintenance 8>>"$ax6_sub_gate" && ax6_watchdog_streams 8>>"$ax6_sub_gate"
'''
        shell=shlex.split(os.getenv('AX6_TEST_SHELL','/bin/sh'))
        for key in ['normal','busy','pending','jobs'] + (['term'] if guest else []):
            base=Path(temp)/('wd-'+key)
            init(base)
            if key=='jobs':(base/'jobs').touch()
            if key=='term':(base/'term').touch()
            if key=='pending':(base/'openclash_subs.pending').write_text(record)
            with locked(base,'openclash_subs.maintenance' if key=='busy' else 'other'):
                r=subprocess.run(shell+['-c',selected],cwd=base,timeout=5,text=True,capture_output=True)
            expected=dict(jobs=(0,'J\nT\nS\n'),normal=(0,'T\nS\n'),busy=(1,''),pending=(1,'K\n'),term=(-15,'T\n'))[key]
            actual=(r.returncode,(base/'events').read_text() if (base/'events').exists() else '')
            assert actual==expected,(actual,expected,r.stderr)
            assert (base/'openclash_subs.watch').read_text().endswith(':301\n')
            with locked(base,'openclash_subs.maintenance'):pass
            print('WATCHDOG PASS',key)

        # Actual ash subshell and exec, synthetic cgroup files only. Do not
        # let a failed migration disable OpenClash or start the subscriber.
        for op in ('subscribe','stop','recover','jobs'):
            assert wd.count('ax6_watchdog_launch '+op)==1
        child=wd[wd.index('ax6_watchdog_leave_group()\n'):wd.index('\nax6_watchdog_maintenance()\n')]
        child=(child.replace('/sys/fs/cgroup/cgroup.subtree_control','controller')
               .replace('/sys/fs/cgroup/cgroup.procs','moved')
               .replace('/proc/self/cgroup','membership').replace('/proc/$pid/cgroup','membership')
               .replace('/usr/share/openclash/openclash.sh','./dispatch')
               .replace('/etc/init.d/openclash','./dispatch'))
        assert all(p not in child for p in ['/sys/','/etc/init.d/','/usr/share/','/cgroup.procs'])
        native=Path('/proc/self/stat').is_file()
        stub=r'''
echo "$$" > parent
echo "$$ (test) S" > parentstat
uci() { echo "$*" >> changes; }
printf() {
    command printf "$@" || return 1
    if [ "$fault" != stale ]; then echo '0::/' > membership; fi
}
ax6_watchdog_launch "$op"
rc=$?
echo done > parent-done
exit "$rc"
'''
        for key in ['subscribe','stop','recover','other','disabled','missing','write','stale','parent']:
            base=Path(temp)/('cg-'+key)
            base.mkdir()
            script=base/'dispatch'
            script.write_text('#!/bin/sh\necho "$$ $*" > events\n')
            script.chmod(0o700)
            if key!='disabled':
                (base/'controller').touch()
            if key not in ('disabled','missing'):
                group='openclash-watchdog-test' if key=='other' else 'openclash-watchdog'
                (base/'membership').write_text('0::/services/'+group+'/openclash-watchdog\n')
            if key=='write':(base/'moved').mkdir()
            selected=child
            if key=='parent':
                selected=selected.replace('/proc/self/stat','parentstat')
            elif not native:
                (base/'childstat').write_text('100001 (mock) S\n')
                selected=selected.replace('/proc/self/stat','childstat')
            op=key if key in ('subscribe','recover') else 'stop'
            r=subprocess.run(shell+['-c',selected+stub],cwd=base,timeout=5,text=True,capture_output=True,
                             env=dict(PATH=os.environ['PATH'],op=op,fault=key))
            accepted=key in ('subscribe','stop','recover','other','disabled')
            assert (base/'parent-done').exists() and r.returncode==(0 if accepted else 1),(key,r.returncode,r.stderr)
            assert (base/'events').is_file()==accepted
            assert (base/'changes').is_file()==(accepted and op=='stop')
            assert (base/'moved').is_file()==(key in ('subscribe','stop','recover','stale'))
            if accepted:
                pid,_,args=(base/'events').read_text().strip().partition(' ')
                assert pid!=(base/'parent').read_text().strip()
                assert args==dict(stop='stop',subscribe='',recover='--ax6-recover')[op]
                if native and key in ('subscribe','stop','recover'):
                    assert (base/'moved').read_text().strip()==pid
            print('WATCHDOG CGROUP PASS',key)
