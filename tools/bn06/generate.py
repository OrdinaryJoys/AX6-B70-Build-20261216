"""Render only a detached overlay. Pinned sources, no installed-image writer."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
INPUTS = {
    'rc.common': '0561a248432bfd02f8a120dcc676fbba5c082794fd38b46aaaee77792d53da0f',
    '99_10_run_init': '5abe1789dc60a74c122495476f3ba2684ade29a9f28129788e266e7533ca0934',
    '99_10_failsafe_login': '902aaa4cc4e6e27bbd785fc20d6abf749b0d276d3cec3a81563d8d37baca266a',
    'login.sh': '8f227ddfd76178caa9f247a5ef85e69ad13ba62ce216616dfad278e387e6ad40',
    '99-ax6-wifi-tune': '8887f12d73430f8b2bca671fd10256340c96deba81bd352cca52a2d9928a39a6',
    'mac80211.uc.redacted': '825d02633a81d250e7a4feb2317ce2244b2decf9c32f5ea8b8cdbaa5b75a3d0e',
}
GATE = '''# AX6 BN-06: no service side effects before admission.
case "$action" in
    stop|shutdown|disable|enabled|enable|help|depends) ;;
    *)
        [ ! -e /etc/.ax6-enrollment-pending ] && [ ! -L /etc/.ax6-enrollment-pending ] &&
        [ -f /dev/.ax6-enrolled ] && [ ! -L /dev/.ax6-enrolled ] &&
        read -r ax6_boot < /proc/sys/kernel/random/boot_id &&
        read -r ax6_ready < /dev/.ax6-enrolled &&
        [ "${#ax6_boot}" -eq 36 ] && [ "$ax6_ready" = "$ax6_boot" ] || exit 1
        unset ax6_boot ax6_ready
        ;;
esac
'''


def read(name):
    data = (HERE / 'fixtures' / name).read_bytes()
    if sha256(data).hexdigest() != INPUTS[name]:
        raise ValueError('source drift: ' + name)
    return data.decode()


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('anchor drift')
    return text.replace(old, new)


def render():
    # 80_mount_root has already restored sysupgrade files. No interactive
    # work here. procd must reach askconsole even if admission is denied.
    hook = once(read('99_10_run_init'), '\tpreinit_ip_deconfig\n',
                '\tpreinit_ip_deconfig\n\t/usr/libexec/ax6-enroll admit || :\n')
    rc = once(read('rc.common'), 'shift 2\n', 'shift 2\n\n' + GATE)
    wifi = once(read('mac80211.uc.redacted'), "set ${si}.disabled='0'", "set ${si}.disabled='1'")
    tune = once(read('99-ax6-wifi-tune'), '    uci -q set "wireless.${radio}.disabled=0"\n', '')
    login = read('login.sh').split('[ "$(uci -q get system.', 1)[0]
    read('99_10_failsafe_login')  # must remain the upstream physical rescue hook
    return {
        'lib/preinit/99_10_run_init': hook,
        'lib/preinit/99_10_failsafe_dropbear': '# No network login in physical failsafe.\n',
        'etc/rc.common': rc,
        'usr/libexec/ax6-enroll': (HERE / 'enroll.sh').read_text(),
        'usr/libexec/login.sh': login + 'exec /usr/libexec/ax6-enroll console\n',
        'lib/wifi/mac80211.uc': wifi,
        'etc/uci-defaults/99-ax6-wifi-tune': tune,
        'etc/uci-defaults/50-root-passwd': '# Local enrollment owns the root account.\nexit 0\n',
        'etc/uci-defaults/50-dropbear': '# Never import board credentials.\nexit 0\n',
    }


def stage(out):
    data = render()
    if out.parent.resolve() != HERE:
        raise ValueError('detached candidate only')
    out.mkdir(mode=0o700)
    for name, text in data.items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o644 if name.startswith('lib/') else 0o755)


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit('no destination accepted')
    stage(HERE / 'candidate-only')
