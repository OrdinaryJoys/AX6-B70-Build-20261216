# SPDX-License-Identifier: GPL-2.0-only
"""The protected profile uses fixed commands, no shell fragments from UCI."""
import json
import os
from pathlib import Path
import re
import stat
from oc_tx import directory, require, syncdir

FILE=Path('/etc/crontabs/root')
CONF=Path('/etc/config/openclash')
MAX=128*1024
TASKS={
    'subscription':('auto_update','auto_update_time','config_update_week_time',('/usr/share/openclash/openclash.sh',)),
    **{k:(k+'_auto_update',k+'_update_day_time',k+'_update_week_time',
          ('/usr/share/openclash/openclash_geo.sh','ipdb' if k=='geo' else k))
       for k in ('geo','geosite','geoip','geoasn')},
    'chnr':('chnr_auto_update','chnr_update_day_time','chnr_update_week_time',('/usr/share/openclash/openclash_chnroute.sh',)),
    'restart':('auto_restart','auto_restart_day_time','auto_restart_week_time',('/etc/init.d/openclash','restart')),
}
PREFIX='/usr/sbin/ax6-guard-v2 oc-due '
MARK=' #openclash-cron-task'
HOUR=r'(?:[0-9]|1[0-9]|2[0-3])'
DAY=r'[0-6*]'
COMMANDS={cmd.encode() for k,(_,_,_,argv) in TASKS.items() for cmd in (' '.join(argv),PREFIX+k)}
OWNED=re.compile(('0 '+HOUR+r' \* \* '+DAY+r' (.+)'+MARK).encode())
KEYS=('enable','config_auto_update_mode','config_update_interval')+tuple(
    field for spec in TASKS.values() for field in spec[:3])
READ='''
let cursor=require('uci').cursor();
if (!cursor || !cursor.load("openclash")) exit(1);
let data=cursor.get_all("openclash","config");
if (!data || data[".type"]!="openclash") exit(2);
let result={};
for (let key in '''+json.dumps(KEYS)+''')
    if (exists(data,key)) result[key]=data[key];
print(sprintf("%J",result));
'''


def settings(r):
    require(not r.run('uci','-q','changes','openclash').strip())
    src=r.read(CONF,4*1024*1024)
    values=json.loads(r.run('/usr/bin/ucode','-e',READ,timeout=1))
    require(type(values) is dict and values.keys()<=set(KEYS) and
            all(type(v) is str and len(v)<=12 for v in values.values()))
    require(r.read(CONF,4*1024*1024)==src and not r.run('uci','-q','changes','openclash').strip())
    return values


def planned(values):
    require(values.get('enable')=='1')
    out={}
    for k,(flag,h,d,_) in TASKS.items():
        require(values.get(flag,'0') in ('0','1'))
        if values.get(flag)!='1':
            continue
        if k=='subscription':
            kind=values.get('config_auto_update_mode','0')
            require(kind in ('0','1'))
            if kind=='1':
                require(re.fullmatch('[1-9][0-9]{0,7}',values.get('config_update_interval','60')))
                continue
        hour,day=values.get(h,'1'),values.get(d,'0')
        require(re.fullmatch(HOUR,hour) and re.fullmatch(DAY,day))
        out[k]=('0 '+hour+' * * '+day+' '+PREFIX+k+MARK+'\n').encode()
    return out


def read():
    directory(FILE.parent)
    try:
        fd=os.open(FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        return b'',None
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
                not s.st_mode&0o022 and s.st_size<=MAX)
        data=f.read(MAX+1)
        t=FILE.lstat()
        require(os.path.samestat(s,t) and t.st_ctime_ns==s.st_ctime_ns and
                s.st_size==len(data) and b'\x00' not in data)
        return data,(s.st_dev,s.st_ino,s.st_ctime_ns)


def compose(prior,jobs):
    keep=[]
    for row in prior.splitlines(keepends=True):
        line=row.removesuffix(b'\n')
        m=OWNED.fullmatch(line)
        if m and m[1] in COMMANDS:
            continue
        # A stale privileged legacy download must never be silently adopted.
        # Ambiguity requires review, with no write to the shared file.
        if not line.lstrip().startswith(b'#'):
            require(not line.rstrip().endswith((MARK.encode(),b'#openclash-overwrite-download')))
        keep.append(row)
    next_=b''.join(keep)
    if jobs and next_ and not next_.endswith(b'\n'):
        next_+=b'\n'
    next_+=b''.join(jobs.values())
    require(len(next_)<=MAX)
    return next_


def main(r,action):
    require(action in ('check','install','remove'))
    with r.lock('oc-cron'):
        previous=read()
        jobs={} if action=='remove' else planned(settings(r))
        after=compose(previous[0],jobs)
        if action=='check' or previous[0]==after:
            return
        require(action=='remove' or planned(settings(r))==jobs)
        require(read()==previous)
        # BusyBox publishes a complete sibling by rename. Do not restart
        # crond (that would kill a cron-initiated service transaction).
        r.run('/usr/bin/crontab','-',body=after,timeout=4)
        require(read()[0]==after)
        syncdir(FILE.parent)


def due(r,name,*,interval=None):
    require(name in TASKS and r.admission_ready())
    values=settings(r)
    rows=planned(values)
    if interval is None:
        require(name in rows and read()[0].splitlines().count(rows[name].rstrip(b'\n'))==1)
    else:
        require(name=='subscription' and name not in rows and values.get('auto_update')=='1'
                and values.get('config_auto_update_mode')=='1'
                and interval==values.get('config_update_interval','60'))
    row=r.service('openclash')
    tag=row['env']['AX6_CORE_TX']
    require(row['running'] is True and r.observe._applied(r.EFFECTIVE,tag))
    if interval is not None:
        watchdog=r.service('openclash-watchdog')
        require(watchdog['running'] is True and
                os.environ.get('AX6_WD_TX')==tag==watchdog['env']['AX6_WD_TX'])
    from oc_tx import activation
    observed=r.observe_now()
    require(observed.tag==tag and activation(r,observed))
    require(r.service('openclash')==row and r.admission_ready() and settings(r)==values)
    argv=TASKS[name][-1]
    os.execve(argv[0],argv,{'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C.UTF-8','HOME':'/root'})
