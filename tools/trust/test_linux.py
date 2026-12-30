"""RAM-only guest integration. No installed keys, flash commands or network."""
import hashlib, json, os, shutil, subprocess as sp, sys, tempfile, time
from pathlib import Path
if not all(Path(f).is_file() for f in ('/audit-init','/tmp/ucert-full','/suite/sysupgrade.bin','/target/bin/busybox')):
    raise SystemExit('requires the detached AX6 Linux test guest')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import stage,bind
import rd02 as rd
import test_rd02 as samples
def must(ok, message):
    if not ok:raise ValueError(message)
def run(*cmd):
    return sp.run(cmd,check=True,capture_output=True,text=True,timeout=20).stdout.strip()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def key(label):
    run('usign','-G','-p',label+'.pub','-s',label+'.sec')
    pub=Path(label+'.pub')
    fp=run('usign','-F','-p',pub)
    shutil.copyfile(pub,root/(fp+'.pub'))
    return fp,sha(pub)
def issue():
    path=Path('next.bin').resolve()
    path.write_bytes(b'offline stock validator test fixture\n')
    meta=Path('meta')
    meta.write_text(json.dumps(dict(supported_devices=['redmi,ax6-stock'],compat_version='1.0',
                  version=dict(revision='r0-1234568',target='qualcommax/ipq807x',board='redmi_ax6-stock'))))
    run('fwtool','-I',meta,path)
    run('/tmp/ucert-full','-I','-c','next.cert','-p','next.pub','-s','next.sec')
    run('usign','-S','-s','next.sec','-m',path,'-x','next.sig')
    # At pinned 57270b24, cert_append returns write_file's Boolean directly.
    # Limit this special contract to fixture creation. Verify the actual bytes.
    cert=Path('next.cert')
    before=cert.read_bytes()
    result=sp.run(['/tmp/ucert-full','-A','-c','next.cert','-x','next.sig'],capture_output=True)
    after=cert.read_bytes()
    print('append',result.returncode,len(before),len(after),len(Path('next.sig').read_bytes()),len(result.stderr))
    raw=Path('next.sig').read_bytes()
    must(result.returncode==1 and not result.stderr and after.startswith(before)
         and after[len(before)+8:]==raw+b'\0'*(-len(raw)%4),'append output')
    run('ucert','-V','-p','next.pub','-m',path,'-c',cert)
    print('APPEND pinned rc=1, full byte suffix and independent ucert verification passed')
    run('fwtool','-S','next.cert',path)
    return path
def put_policy(phase='single',floor=1,epoch=10,expires=None,edit=lambda x:x):
    rows=[f'ax6-v1 redmi,ax6-stock {epoch} {start} {expires or end} {phase}']
    rows+=[f'root {dict(single="current",overlap="prior",retired="revoked")[phase]} {oldfp} {oldhash} {start} {end}']
    if phase!='single':rows+=[f'root current {newfp} {newhash} {start} {end}']
    rows+=[f'image {oldfp} {sha(image)} {sha(Path("/tmp/ref.ucert"))} 10 r0-5150a4c']
    if phase!='single':rows+=[f'image {newfp} {sha(nxt)} {sha(Path("next.cert"))} 11 r0-1234568']
    catalog=root/'policy'
    catalog.write_text(edit('\n'.join(rows)+'\n'))
    for k in 'ab':
        run('usign','-S','-m',catalog,'-x',root/f'policy.{k}.sig','-s',k+'.sec')
    (root/'anchor').write_text(f'anchor 10 {floor} {sha(catalog)}\n')
def witness(offset=0):
    up=int(float(Path('/proc/uptime').read_text().split()[0]))
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    clock.write_text(f'{boot} {up} {int(time.time())+offset}\n')
def trial(name,file,reason=None):
    r=sp.run([verifier,file],capture_output=True,text=True,timeout=30)
    ok=(r.returncode==0 and r.stdout.startswith('AX6-VERIFIED ')) if not reason else (
        r.returncode!=0 and 'AX6 trust rejected '+reason in r.stderr and not r.stdout)
    must(ok,(name,r.returncode,r.stdout,r.stderr))
    print('PASS',name,reason or 'verified',flush=True)
def validator(body):
    # Extract read-only decision functions only. No init of upgrade libraries.
    init='''. /target/usr/share/libubox/jshn.sh
. /target/lib/upgrade/fwtool.sh
v() { :; }
REQUIRE_IMAGE_METADATA=1
SAVE_CONFIG=0
uci() { if [ "$COMPAT" = 1 ]; then echo 2.0; else echo 1.0; fi; }
board_name() { cat /tmp/sysinfo/board_name; }
find_mtd_index() { [ "$1" = rootfs ] && echo 12; }
identify_if_gzip() { :; }
identify() { echo tar; }
'''
    for n,digest,functions in [
        ('platform','240b81b9da27a6ba1a02df195f045616265b625df557043d8eeb0a01d0c79183',
         ['xiaomi_stock_get_upgrade_part','xiaomi_stock_check_image_size','platform_check_image']),
        ('nand','5e17f9becabaf2543d3b6e92b10aa3f6004b8e48ab366e50df6aafa8f9db41e7',
         ['nand_verify_if_gzip_file','nand_verify_tar_file','nand_do_platform_check'])]:
        src=Path('/suite/stock-'+n)
        must(sha(src)==digest,'unexpected '+n)
        raw=src.read_text()
        for f in functions:
            begin=raw.index('\n'+f+'() {')
            init+=raw[begin:raw.index('\n}',begin)+2]+'\n'
    init+='''
if [ "$NAND_ERROR" = 1 ]; then nand_do_platform_check() { return 1; }; fi
'''
    return init+body[body.index('VALID=1'):].replace('/usr/libexec/ax6-check-stock',str(verifier))
def outer(label,body,file,valid,compat=0,nand=0,size=107216896):
    info=Path('/tmp/sysinfo')
    info.mkdir(exist_ok=True)
    (info/'board_name').write_text('redmi,ax6-stock\n')
    mtd=Path.cwd()/'geometry/mtd12'
    mtd.mkdir(parents=True,exist_ok=True)
    for k,val in dict(erasesize=131072,writesize=2048,size=size,bad_blocks=0).items():
        (mtd/k).write_text(str(val)+'\n')
    r=sp.run(['/tool/sh','-c',validator(body),'validator',str(file)],capture_output=True,text=True,
        env={**os.environ,'PATH':'/tool:'+os.environ['PATH'],'FORCE':'1','COMPAT':str(compat),
             'MTD_SYSFS':str(mtd.parent),'NAND_ERROR':str(nand)},timeout=30)
    try:
        j=json.loads(r.stdout)
        must(r.returncode==0 and bool(j['valid'])==valid and bool(j['forceable'])==valid, (label,j,r.stderr))
        must(bool(j['tests']['fwtool_signature'])==(label not in ('candidate-no-ucert','force-on-bad-signature')),
             ('signature',label,j))
        must(bool(j['tests']['fwtool_device_match'])==(not compat), ('compat',label,j,r.stderr))
        if valid or label=='size-limit':
            must('verifying sysupgrade tar file integrity' in r.stderr,('NAND branch',label))
        if label=='size-limit':
            must('usable PEBs' in r.stderr,('PEB branch',label))
    except json.JSONDecodeError:
        raise ValueError((label,r.stdout,r.stderr))
    # Run only the boolean decision. Do not execute sysupgrade, hooks or flash I/O.
    src=Path('/target/sbin/sysupgrade')
    must(sha(src)=='ca3a1f7183b5cd82e93b4448f2562ddbf3cb23faf1ebed69b924b2239e86ac13','unexpected caller')
    raw=src.read_text()
    section=raw[raw.index('json_get_var valid "valid"'):raw.index('if [ -n "$CONF_IMAGE" ]; then')]
    head='. /target/usr/share/libubox/jshn.sh\njson_load "$1" || exit 2\nFORCE=$2\n'
    for force in ('0','1'):
        t=sp.run(['/tool/sh','-c',head+section+'exit 0\n','decision',r.stdout,force],
                 capture_output=True,text=True,timeout=10)
        must(t.returncode==(0 if valid else 1) and (valid or 'Image check failed.' in t.stderr),
             ('decision',label,force,t.returncode,t.stderr))
    print('DECISION',label,'normal and force passed')
    print('OUTER',label,'valid',j['valid'],'forceable',j['forceable'])
def pairing():
    bundle=Path('pins').resolve()
    bundle.mkdir()
    plan=samples.fixture(bundle)
    shutil.copyfile(image,bundle/'image.bin')
    plan.update(image_sha=sha(image),target_rev='r0-5150a4c',signer_sha=oldhash,signer_fp=oldfp)
    for n,bad in enumerate(['','signer','revision','expired','artifact']):
        p=dict(plan)
        if bad=='signer':p.update(signer_sha=newhash,signer_fp=newfp)
        if bad=='revision':p.update(target_rev='r0-1111111')
        f=bundle/('plan'+str(n)); f.write_bytes(rd.canon(p))
        m=bundle/('manifest'+str(n))
        d=rd.issue(bundle,f,sha(f),m,samples.NOW)
        def observation(phase,details):
            obs=bundle/'obs'
            obs.write_bytes(rd.canon(dict(window=p['window'],manifest_sha=d,stage=phase,observed=details)))
            return obs
        a=observation('preflight',dict(boot=p['old_boot'],revision=p['old_rev'],live_mtd12=p['mtd_before']))
        previous=rd.digest(rd.canon(rd.verify(bundle,m,d,p['window'],'preflight',a,samples.NOW)))
        a=observation('d01',dict(boot=p['old_boot'],revision=p['old_rev'],remote_image=p['image_sha'],
                      signer_sha=p['signer_sha'],signer_fp=p['signer_fp']))
        calls=[]
        def sample_clock():
            # Second receipt check happens after the real signature verifier.
            calls.append(1)
            if len(calls)==2:
                if bad=='expired':return rd.stamp(p['expires'])
                if bad=='artifact':(bundle/'rollback.bin').write_bytes(b'changed backup')
            return samples.NOW
        try:
            res=bind.check(bundle,m,d,p['window'],a,previous,verifier,sample_clock)
        except ValueError as e:
            expected={'signer':'disagree','revision':'disagree','expired':'outside window',
                      'artifact':'artifact digest mismatch'}
            must(bad and expected[bad] in str(e),str(e))
            if bad in ('expired','artifact'):must(len(calls)==2,'missing recheck')
        else:
            must(not bad and res['local_signature'] and not res['device_verified'],bad)
        print('PAIR',bad or 'bound','PASS')
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    root=Path(tmp)/'root'
    root.mkdir()
    clock=Path(tmp)/'witness'
    witness()
    start=int(time.time())-600
    end=start+86400
    old=Path('/target/usr/libexec/validate_firmware_image')
    try:stage.render(old.read_bytes()+b'changed')
    except ValueError:print('STAGE drift rejected')
    else:raise AssertionError('validator drift')
    stage.stage(old,Path(tmp)/'out')
    out=Path(tmp)/'out/usr/libexec'
    candidate=(out/'validate_firmware_image').read_text()
    verifier=out/'ax6-check-stock'
    verifier.write_text(verifier.read_text().replace('#!/bin/sh','#!/tool/sh').replace('/rom/etc/ax6-trust',str(root))
        .replace('/var/run/ax6-trusted-time',str(clock)).replace('PATH=/usr/bin','PATH=/tool:/usr/bin'))
    image=Path('/suite/sysupgrade.bin')
    oldfp='2c2fc264ac4c5210'
    oldhash=sha(Path('/suite/reference.pub'))
    shutil.copyfile('/suite/reference.pub',root/(oldfp+'.pub'))
    newfp,newhash=key('next')
    nxt=issue()
    for role in 'ab':
        key(role)
        shutil.copyfile(role+'.pub',root/(role+'.pub'))
    put_policy()
    trial('B84b',image)
    trial('unlisted',nxt,'policy')
    outer('positive',candidate,image,True)
    outer('compat-error',candidate,image,False,1)
    outer('size-limit',candidate,image,False,size=33554432)
    outer('nand-error',candidate,image,False,nand=1)
    verifier_path=Path('/usr/bin/ucert')
    verifier_path.rename('/tmp/held')
    try:
        outer('archived-no-ucert',old.read_text(),image,True)
        outer('candidate-no-ucert',candidate,image,False)
    finally:Path('/tmp/held').rename(verifier_path)
    trial('unsigned-unlisted',Path('meta').resolve(),'policy')
    put_policy('overlap')
    trial('old-in-overlap',image)
    trial('new-in-overlap',nxt)
    # At the policy boundary assume a mistaken approval and require the
    # actual signature and firmware parser to reject the test artifact.
    unsigned=Path('unsigned.bin').resolve()
    unsigned.write_bytes(b'unsigned test fixture\\n')
    put_policy('overlap',edit=lambda s:s.replace(sha(nxt),sha(unsigned)))
    trial('unsigned-permitted-digest',unsigned,'missing-signature')
    changed=Path('changed.bin').resolve()
    changed.write_bytes(b'different local test payload\\n')
    run('fwtool','-I','meta',changed)
    run('fwtool','-S','next.cert',changed)
    put_policy('overlap',edit=lambda s:s.replace(sha(nxt),sha(changed)))
    trial('different-signed-body',changed,'signature')
    outer('force-on-bad-signature',candidate,changed,False)
    swapped=lambda s:s.replace(newfp+' '+newhash,oldfp+' '+oldhash).replace(
        'root prior '+oldfp+' '+oldhash,'root prior '+newfp+' '+newhash).replace(
        'image '+newfp,'image '+oldfp)
    put_policy('overlap',edit=swapped)
    trial('wrong-signer-valid-fingerprint',nxt,'signature')
    put_policy('overlap',edit=lambda s:s.replace(sha(Path('next.cert')),'1'*64))
    trial('certificate-mismatch',nxt,'certificate')

    put_policy('retired')
    trial('new-after-rotation',nxt)
    trial('revoked-prior',image,'policy')
    put_policy('overlap',floor=11)
    trial('downgrade',image,'policy')
    trial('new-at-floor',nxt)
    put_policy(epoch=9)
    trial('policy-replay',image,'policy')
    put_policy(expires=start+100)
    trial('expired-policy',image,'policy')
    put_policy(edit=lambda x:x.replace(oldhash+' '+str(start),oldhash+' '+str(end-50)))
    trial('early-root',image,'policy')
    put_policy(edit=lambda x:x.replace(oldhash+' '+str(start)+' '+str(end),oldhash+' '+str(start)+' '+str(start+2)))
    trial('expired-root',image,'policy')
    put_policy(edit=lambda x:x+x.splitlines()[-1]+'\n')
    trial('duplicate',image,'policy')
    put_policy(edit=lambda x:x.replace('r0-5150a4c','r0-1111111'))
    trial('revision',image,'identity')
    put_policy()
    clock.unlink()
    trial('no-clock',image,'time-source')
    witness()
    line=clock.read_text()
    clock.write_text(line+line)
    trial('double-clock',image,'time-format')
    clock.write_text('unknown-boot '+line.split(' ',1)[1])
    trial('wrong-boot',image,'boot')
    witness(-500)
    trial('clock-jump',image,'stale-clock')
    witness()
    shutil.copyfile('next.pub',root/(oldfp+'.pub'))
    trial('wrong-root',image,'root-identity')
    shutil.copyfile('/suite/reference.pub',root/(oldfp+'.pub'))
    shutil.copyfile(root/'a.pub',root/'b.pub')
    shutil.copyfile(root/'policy.a.sig',root/'policy.b.sig')
    trial('same-review-key',image,'distinct-roles')
    shutil.copyfile('b.pub',root/'b.pub')
    trial('invalid-second-attestation',image,'role-b')
    put_policy()
    (root/'policy').write_bytes((root/'policy').read_bytes()+b'\n')
    trial('tampered-catalog',image,'role-a')
    put_policy()
    pairing()
    print('TRUST COMPLETE')
