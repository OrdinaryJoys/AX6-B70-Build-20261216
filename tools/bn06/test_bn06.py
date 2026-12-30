#!/usr/bin/env python3
"""Exercise the generated shell code. No mounts, host account access or daemons."""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from generate import HERE, render, read

shell = shlex.split(os.environ.get('AX6_TEST_SHELL', '/bin/sh'))
output = render()
for name, text in output.items():
    if name != 'lib/wifi/mac80211.uc':
        subprocess.run(shell + ['-n'], input=text, text=True, check=True)


def require(ok, label):
    if not ok:
        raise SystemExit('FAIL ' + label)
    print('PASS', label)


with tempfile.TemporaryDirectory(dir=HERE) as tmp:
    d = Path(tmp)
    for name in ('etc', 'tmp', 'lib/functions', 'dev', 'proc/sys/kernel/random'):
        (d / name).mkdir(parents=True)
    (d / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/ash\n')
    (d/'etc/passwd').chmod(0o644)
    shadow = d / 'etc/shadow'
    ready = d / 'dev/.ax6-enrolled'
    boot_id = d/'proc/sys/kernel/random/boot_id'
    boot_id.write_text('b81bb1b5-e752-456f-bf32-bbe76bfab3df\n')
    mounts = d/'proc/mounts'
    valid_mounts = ('ubi0:rootfs_data /overlay ubifs rw,noatime 0 0\n'
                    'overlayfs:/overlay / overlay rw,lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work 0 0\n')
    mounts.write_text(valid_mounts)
    pending = d / 'etc/.ax6-enrollment-pending'
    # Artificial shape only, not a password or a copied credential.
    dummy = 'root:$5$demoSalt$' + 'Z'*43 + ':0:0:99999:7:::\n'
    (d/'new').write_text(dummy)
    (d/'lib/functions.sh').write_text('list_contains() { return 0; }\n')
    (d/'lib/functions/service.sh').touch()
    leaf = d/'service'
    leaf.write_text('echo entered >> "$D/events"\nstart() { :; }\n')
    def redirect(text):
        for path in ('/etc/', '/tmp/', '/dev/.ax6-enrolled', '/proc/mounts',
                     '/proc/sys/kernel/random/boot_id', '/sysupgrade.tgz'):
            text = text.replace(path, '"$D"'+path)
        return text
    helper = redirect(output['usr/libexec/ax6-enroll'])
    # Replace every write-capable external dependency before execution.
    helper = helper.replace('/bin/passwd root', 'mock_passwd root').replace('/bin/login', 'echo LOGIN')
    helper = helper.replace('/bin/busybox ls -ldn', 'fixture_ls').replace('/bin/busybox cmp', 'cmp')
    helper = helper.replace('/usr/sbin/ax6-guard secrets', 'fixture_guard')
    helper = helper.replace('case "$1" in', '''
sync() { :; }
fixture_ls() {
    ls -ldn "$1" | awk '{ $1=substr($1,1,10); $3=0; $4=0; print }'
}
fixture_guard() { [ "$OUTCOME" != unsafe ]; }
mock_passwd() {
    [ "$1" = root ] && [ "$OUTCOME" != cancel ] || return 1
    cat "$D/new" >"$D/etc/shadow" || return 1
    [ "$OUTCOME" != interrupt ]
}
if [ "$PHYSICAL" = yes ]; then physical() { :; }; local_terminal() { :; }; fi
case "$1" in''')
    for path in ('/bin/passwd', '/bin/login', ' /etc/', ' /tmp/'):
        if path in helper:
            raise ValueError('unsafe fixture expansion')
    (d/'helper').write_text(helper)
    gate = output['etc/rc.common'].replace('/etc/.ax6-', '"$D"/etc/.ax6-').replace('/dev/.ax6-', '"$D"/dev/.ax6-').replace('/proc/sys/', '"$D"/proc/sys/')
    hook = output['lib/preinit/99_10_run_init'].replace('/usr/libexec/ax6-enroll admit', '(set -- admit; . "$D/helper")')
    boot = 'boot_hook_add() { :; }; preinit_ip_deconfig() { :; }\n' + hook + '\nrun_init\n'

    def run(body, *args, physical='no', outcome='ok', answer=''):
        env = dict(PATH=os.environ['PATH'], D=tmp, IPKG_INSTROOT=tmp, PHYSICAL=physical, OUTCOME=outcome)
        return subprocess.run(shell + ['-c', body, 'fixture', *args], cwd=d, env=env,
                              timeout=4, capture_output=True, input=answer+'\n', text=True)

    def console(**kw):
        return run('. "$D/helper"', 'console', **kw)

    def admitted():
        result = run(boot)
        if result.returncode:
            raise SystemExit('preinit blocked')
        return ready.is_file() and ready.read_bytes()==boot_id.read_bytes()

    def denied():
        return all(run(gate, str(leaf), action).returncode == 1
                   for action in ('boot', 'start', 'reload', 'restart', 'trace', 'custom'))

    blank = 'root:::0:99999:7:::\n'
    shadow.write_text(blank)
    shadow.chmod(0o600)
    require(not admitted() and denied() and not (d/'events').exists(), 'clean boot, no service sourced')
    ready.write_bytes(boot_id.read_bytes())
    require(not admitted() and not ready.exists() and denied(), 'preinit revokes stale ready itself')
    for f in (d/'sysupgrade.tgz', d/'tmp/sysupgrade.tar'):
        f.write_bytes(b'hold')
        require(not admitted() and denied() and console(physical='yes',answer='ENROLL').returncode!=0
                and f.read_bytes()==b'hold' and not pending.exists(), f.name+' held intact')
        f.unlink()
    for kind, bad in [('ram',valid_mounts.replace('ubifs','tmpfs')),
                      ('read-only',valid_mounts.replace(' rw,',' ro,')),
                      ('wrong upper',valid_mounts.replace('/overlay/upper','/tmp/upper'))]:
        mounts.write_text(bad)
        require(not admitted() and denied() and console(physical='yes',answer='ENROLL').returncode!=0
                and not pending.exists(), kind+' storage withheld')
    mounts.write_text(valid_mounts)
    require(console(answer='ENROLL').returncode != 0 and not pending.exists(), 'no console, no enrollment')
    require(console(physical='yes', answer='NO').returncode != 0 and not pending.exists(), 'no physical confirmation')
    require(console(physical='yes', answer='ENROLL', outcome='cancel').returncode != 0 and
            pending.exists() and not admitted(), 'cancel before password write')
    require(console(physical='yes', answer='ENROLL', outcome='interrupt').returncode != 0 and
            shadow.read_text()==dummy and not admitted() and denied(), 'interrupted after password write')
    result = console(physical='yes', answer='ENROLL')
    require(result.returncode==0 and not pending.exists() and denied() and
            'demoSalt' not in result.stdout+result.stderr, 'confirmed, no live activation or disclosure')
    require(admitted() and run(gate, str(leaf), 'boot').returncode==0 and
            (d/'events').read_text()=='entered\n', 'subsequent boot enters service')
    require(admitted() and shadow.read_text()==dummy and console(physical='yes').stdout=='LOGIN\n',
            'retained hash unchanged, local login requires authentication')
    ready.write_text('28f48545-e752-456f-bf32-bbe76bfab3df\n')
    require(denied() and admitted(), 'cross-boot token rejected')
    pending.mkdir()
    require(denied() and not admitted() and not ready.exists(), 'pending revokes prior token')
    pending.rmdir()
    (d/'sysupgrade.tgz').touch()
    require(not admitted() and denied(), 'registered but unreviewed restore withheld')
    (d/'sysupgrade.tgz').unlink()
    for label, bad in [('duplicate', dummy+blank), ('locked key-only', blank.replace(':::', ':!:0:')),
                       ('malformed', dummy[:-15]), ('missing root', '')]:
        shadow.write_text(bad)
        require(not admitted() and denied() and console(physical='yes', answer='ENROLL').returncode!=0
                and shadow.read_text()==bad, label+' preserved for physical recovery')
    shadow.unlink()
    require(not admitted() and denied(), 'missing shadow fails closed')
    # A physical failsafe operator mounts the overlay and replaces credentials.
    # Exercise the next boot, not mount_root or any actual rescue commands.
    shadow.write_text(dummy.replace('$5$', '$6$').replace('Z'*43, 'Y'*86))
    shadow.chmod(0o600)
    require(admitted(), 'recovered hash accepted on next boot')
    require('boot_hook_add failsafe failsafe_shell' in read('99_10_failsafe_login') and
            'boot_hook_add' not in output['lib/preinit/99_10_failsafe_dropbear'],
            'physical failsafe retained, network failsafe removed')
    wifi = output['lib/wifi/mac80211.uc']
    require(".disabled='1'" in wifi and '.key=' not in wifi and
            '.disabled=0' not in output['etc/uci-defaults/99-ax6-wifi-tune'], 'new WiFi disabled, no shared key')

    def status(label, expected='CREDENTIAL_HOLD', **kw):
        before = (shadow.read_bytes(), ready.read_bytes() if ready.exists() else None, pending.exists())
        result = run('. "$D/helper"', 'credential-check', physical=kw.pop('physical','yes'), **kw)
        after = (shadow.read_bytes(), ready.read_bytes() if ready.exists() else None, pending.exists())
        if (result.returncode != int(expected!='LOCAL_RECORD_OK') or result.stderr or before != after or
                result.stdout != (expected+'\n' if expected else '')):
            raise SystemExit('FAIL credential-check '+label)
        print('CREDENTIAL_CHECK', label)

    status('local_valid','LOCAL_RECORD_OK')
    status('nonphysical','',physical='no')
    status('guard_rejected',outcome='unsafe')
    pending.mkdir()
    status('pending')
    pending.rmdir()
    ready.write_text('28f48545-e752-456f-bf32-bbe76bfab3df\n')
    status('stale_boot')
    assert admitted()
    prior=shadow.read_bytes()
    shadow.write_text(blank)
    status('empty')
    shadow.write_bytes(prior)
    passwd=d/'etc/passwd'
    owner=passwd.read_text()
    for name, bad in [('uid_alias',owner+'other:x:00:0:other:/tmp:/bin/false\n'),
                      ('wrong_group',owner.replace(':0:0:',':0:2:')),
                      ('duplicate_root',owner+owner)]:
        passwd.write_text(bad)
        status(name)
        assert not admitted()
        passwd.write_text(owner)
        assert admitted()
    backup=d/'etc/shadow-'
    backup.write_bytes(prior)
    backup.chmod(0o600)
    for f, label, unsafe in [(shadow,'primary',0o644),(backup,'backup',0o644),(passwd,'passwd',0o666)]:
        old_mode=f.stat().st_mode & 0o777
        f.chmod(unsafe)
        status(label+'_mode')
        assert not admitted() and console(physical='yes').returncode!=0 and (f.stat().st_mode&0o777)==unsafe
        f.chmod(old_mode)
        assert admitted()
    backup.unlink()
    os.link(shadow,backup)
    status('hardlink')
    backup.unlink()
    backup.symlink_to('absent')
    status('dangling_backup')
    backup.unlink()
    (d/'etc/shadow+').touch()
    status('incomplete_write')
    (d/'etc/shadow+').unlink()
    status('rechecked','LOCAL_RECORD_OK')
