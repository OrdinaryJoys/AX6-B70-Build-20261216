# SPDX-License-Identifier: GPL-2.0-only
"""Stage edited subscription parameters away from the active UCI package."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import oc_temp
import oc_tx as tx
import oc_ui as ui
from oc_tx import require

BOOL=('emoji','udp','sort','node_type','rule_provider','tfo','tls13','skip_cert_verify')
CONVERSION=('convert_address','template','custom_template_url')
LISTS=('sub_headers','keyword','ex_keyword','custom_params')
FIELDS=BOOL+CONVERSION+LISTS+('name','address','sub_ua','sub_convert','keyword_option','de_ex_keyword')
RENDER=r'''
const fs = require("fs");
const uci = require("uci");
const root = ARGV[0], pkg = ARGV[1];
const req = json(fs.readfile(root+"/fields"));
let ctx = uci.cursor(root, root+"/changes", "");
let sec = null, matches=0;
if (!ctx || !ctx.load(pkg)) exit(1);
ctx.foreach(pkg,"config_subscribe",function(row) {
    if (row.name === req.values.name || (!row.name && req.values.name === "config")) {
        matches++;
        sec=row[".name"];
    }
});
if (matches>1) exit(2);
if (!sec) sec=ctx.add(pkg,"config_subscribe");
if (!sec) exit(3);
let current=ctx.get_all(pkg,sec);
if (!current) exit(4);
for (let k in req.fields) {
    if (exists(req.values,k)) {
        if (!ctx.set(pkg,sec,k,req.values[k])) exit(5);
    }
    else if (exists(current,k) && !ctx.delete(pkg,sec,k)) exit(6);
}
if (!ctx.save(pkg) || !ctx.commit(pkg)) exit(7);
let verify=uci.cursor(root,root+"/changes","");
if (!verify || !verify.load(pkg)) exit(8);
let observed={};
matches=0;
verify.foreach(pkg,"config_subscribe",function(row) {
    if (row.name===req.values.name) {
        matches++;
        for (let k in req.fields)
            if (exists(row,k)) observed[k]=row[k];
    }
});
if (matches!=1) exit(9);
print(sprintf("%J",observed));
'''


def fields(spec):
    require(type(spec) is dict and set(spec)==set(FIELDS))
    for v in spec.values():
        require(type(v) is str and len(v.encode())<=16384 and
                not re.search(r'[\x00-\x09\x0b-\x1f\x7f]',v))
    name=spec['name']
    require(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',name))
    require(all(spec[k] in ('true','false') for k in BOOL) and spec['skip_cert_verify']=='false')
    require(spec['sub_convert'] in ('0','1') and spec['keyword_option'] in ('0','1'))
    use=spec['sub_convert']=='1'
    urls=spec['address'].replace('|','\n').splitlines()
    require(1<=len(urls)<=16 and (use or len(urls)==1))
    for uri in urls:
        tx.endpoint(uri)
    spec['address']='\n'.join(urls)
    require(re.fullmatch('[ -~]{1,256}',spec['sub_ua']))
    if use:
        tx.endpoint(spec['convert_address'])
        require('?' not in spec['convert_address'] and
                0<len(spec['template'])<=200 and '\n' not in spec['template'])
        if spec['template']=='0':
            tx.endpoint(spec['custom_template_url'])
        else:
            spec.pop('custom_template_url')
        # Do not forward subscriber credentials to a conversion service.
        require(not spec['sub_headers'])
    else:
        for k in CONVERSION:
            spec.pop(k)
        spec['custom_params']=''
    for k in LISTS:
        lines=[v.strip() for v in spec[k].split('\n') if v.strip()]
        require(len(lines)<=32 and len(set(lines))==len(lines))
        if lines:
            spec[k]=lines
        else:
            spec.pop(k)
    return {k:v for k,v in spec.items() if v}


def fetch(r,base):
    src=ui.stage(base)
    require(stat.S_IMODE(src.stat().st_mode)==0o600)
    values=fields(json.loads(tx.safe(src,32768)))
    name=values['name']
    raw=tx.RAW/(name+'.yaml')
    tx.name_ok(raw)
    with ui.exclusive(ui.SUBS),r.lock('oc-journal'):
        require(not tx.header(r) and not tx.selection(r))
        selection=ui.flags(r)
        before=tx.safe(ui.CONF)
        prior=tx.current(r,raw)
    with oc_temp.workspace(r,'ax6_edit_') as (work,hold):
        folder=Path(work)
        pkg=folder.name
        (folder/'changes').mkdir(mode=0o700)
        tx.put(folder/pkg,before)
        tx.put(folder/'fields',r.encode(dict(fields=FIELDS,values=values)))
        seen=r.run('/usr/bin/ucode','-e',RENDER,work,pkg,timeout=4,pass_fds=(hold,))
        require(json.loads(seen)==values)
        edited=tx.safe(folder/pkg)
        (folder/pkg).rename(folder/'openclash')
        # No secret, custom URL, shell fragment or arbitrary command in argv.
        subprocess.run(['/usr/share/openclash/openclash.sh',name,'norestart'],
                       env=dict(ui.ENV,AX6_SUB_PREVIEW=work),pass_fds=(hold,),
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,check=True,timeout=65)
        staged=tx.safe(folder/'verified.yaml')
        with ui.exclusive(ui.SUBS),r.lock('oc-journal'):
            require(not tx.header(r) and not tx.selection(r) and ui.flags(r)==selection and
                    tx.safe(ui.CONF)==before and tx.current(r,raw)==prior)
            r.event('subscription')
            if prior==r.digest(staged):
                if before!=edited:
                    tx.put(ui.CONF,edited)
                return
            owner=tx.owner_id(r,os.getpid())
            try:
                active=selection['config_path']==str(raw)
                tx.publish_data(r,staged,raw,'3',owner,options=(before,edited))
                h=tx.header(r)
                tx.running_owner(r,h,owner)
                require(tx.safe(ui.CONF)==edited and tx.safe(raw)==staged)
                if active:
                    tx.defer(r,owner)
                    # Do not commit subscriber metadata before the new
                    # render and the named procd generation have agreed.
                else:
                    tx.clear()
            except Exception:
                tx.recover(r,owner)
                raise
