#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent build gate. Never invoke target executables or a live controller."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import stat
import struct
import subprocess
import sys
import tempfile


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
BASE = ROOT / 'AX6-IPQ'
SHELL = runpy.run_path(str(BASE / 'scripts/prepare-shell-privacy.py'))
TOOLS = ROOT / 'tools/guard-net'
STAGE = runpy.run_path(str(TOOLS / 'stage.py'))
DELTA = BASE / 'openclash-v2/delta'
WEB = runpy.run_path(str(TOOLS / 'luci_web.py'))['loaded']()
INIT = 'root/etc/init.d/openclash'
SHARE = 'root/usr/share/openclash/'
RUNTIME = 'usr/lib/ax6-guard/'
CORE = 'etc/openclash/core/clash_meta'
COMMAND = ('/usr/libexec/ax6-guard-exec proxy /etc/openclash/core/clash_meta'
           ' -d /tmp/ax6-openclash/runtime -f /tmp/ax6-openclash/config.yaml')
HOOKS = {'sbin/fw4': ('fw4', 4), 'usr/libexec/ax6-openclash-transaction': ('openclash', 1),
         'usr/sbin/ax6-openclash-fw-health': ('fw4', 1), 'usr/sbin/ax6-openclash-dns-health': ('dns', 1)}
CUSTOM = {'etc/openclash/custom/openclash_custom_overwrite.sh': '-rwxr-xr-x',
          'etc/openclash/custom/openclash_custom_overwrite.rb': '-rw-r--r--'}
SERVICES = {'etc/init.d/ax6-guard-v2': 'service', 'etc/init.d/ax6-guard-resolver': 'resolver',
            'usr/sbin/ax6-guard-v2': 'ax6-guard-v2', 'usr/sbin/ax6-guard-event': 'ax6-guard-event',
            'usr/libexec/ax6-guard-resolver': 'ax6-guard-resolver'}
DEPS = set('openssl-util python3-light python3-ctypes python3-uuid python3-openssl python3-logging '
           'ucode ucode-mod-ubus ucode-mod-uci uci curl ip-full kmod-nf-conntrack-netlink '
           'kmod-inet-diag nftables-json usign ubus dnsmasq-full'.split())
REQUIRED = {INIT, 'root/etc/config/openclash', 'luasrc/controller/openclash.lua',
            'luasrc/model/cbi/openclash/config.lua', 'luasrc/openclash.lua',
            'luasrc/model/cbi/openclash/config-subscribe.lua', 'luasrc/model/cbi/openclash/other-file-edit.lua',
            'luasrc/view/openclash/upload.htm'} | {SHARE + n for n in (
                'YAML.rb', 'yml_change.sh', 'yml_rules_change.sh', 'openclash_ps.sh', 'ax6-stage.rb', 'openclash.sh', 'openclash_core.sh',
                'openclash_debug.sh', 'openclash_history_get.sh', 'openclash_watchdog.sh')}


def need(ok, what):
    if not ok:
        raise ValueError(str(what))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def direct(path):
    need(path.absolute() == path.resolve() and path.is_file() and path.stat().st_nlink == 1, path)
    return path.read_bytes()


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True, timeout=120)


def check_before(oc):
    # V1 pins include a root procd definition. Check the actual composed input
    # before stage.py replaces it. Never accept that definition in a V2 image.
    init = oc / INIT
    workers = oc / SHARE
    for name, action, path in [
            ('subscription', 'check', workers / 'openclash.sh'),
            ('subscription', 'check-watchdog', workers / 'openclash_watchdog.sh'),
            ('task-lock', 'check', workers), ('debug', 'check', workers / 'openclash_debug.sh'),
            ('plugin-luci', 'check', oc)] + [(n, 'check', init) for n in
            ('dns-scope', 'proxy-scope', 'startup-reload-guards', 'apply-serialization', 'state-generation')]:
        run(sys.executable, '-IB', SCRIPTS / ('inject-openclash-' + name + '.py'), action, path)
    for check in ('v6-tun-reload-fix','rt09-rt13-upstream-fixes'):
        run(sys.executable, '-IB', SCRIPTS / ('inject-openclash-' + check + '.py'), 'check', init)
    run('sh', SCRIPTS / 'inject-openclash-rom-core-guard.sh', 'check', init)
    run('sh', BASE / 'scripts/check-openclash-runtime-contract.sh', init)
    for name in ('dns-scope', 'proxy-scope', 'reload-result'):
        run(sys.executable, '-IB', ROOT / 'tests' / ('test-openclash-' + name + '.py'), init)


def injector(name):
    return runpy.run_path(str(SCRIPTS / ('inject-openclash-' + name + '.py')))


def identity(code, function, user, command, guard):
    block, = re.findall(r'^' + function + r'\(\)(?:\n| )\{\n(.*?)^\}', code, re.M | re.S)
    found = re.findall(r'procd_(?:set|append)_param\s+((?:command|user|group|no_new_privs)\s+[^\n]+)', block)
    expected = ['command ' + command, 'user ' + user, 'group ' + user, 'no_new_privs 1']
    need(found == [s + guard for s in expected], function)
    need(not re.search(r'procd_(?:set|append)_param\s+(?:user|group)\b', code.replace(block, '')),
         'additional procd identity')


def scope(code):
    # V1's route, DNS and firewall injectors are verified against the real
    # preimage. V2 never imports their writers or starts a second owner.
    for anchor in ('# AX6 Guard V2 native ingress',
                   '/usr/sbin/ax6-guard-v2 register-proxy || return 1',
                   '/usr/sbin/ax6-guard-v2 oc-joint "$ax6_start_expected"',
                   'ax6_validate_source && /usr/sbin/ax6-guard-v2 oc-current &&',
                   '/usr/sbin/ax6-guard-v2 oc-enter "$RAW_CONFIG_FILE" "$ax6_render_owner"',
                   '/usr/sbin/ax6-guard-v2 oc-install "$TMP_CONFIG_FILE" "$CONFIG_FILE" "$ax6_render_owner" "$ax6_input_hash"',
                   '/usr/sbin/ax6-guard-v2 oc-confirm "$ax6_start_expected" "$ax6_launch_raw" "$ax6_input_hash" "$ax6_render_owner" || return 1',
                   'ax6_revocation_rc=1',
                   'ax6_options_before=$(sha256sum /etc/config/openclash) || exit 1',
                   '*:"$ax6_options_before"|*:"$ax6_options_before":journal) ;;',
                   '[ "$ax6_revocation_rc" = 0 ] || ax6_stop_state_rc=$ax6_revocation_rc',
                   '/usr/sbin/ax6-guard-v2 oc-ready "$ax6_start_expected" "$AX6_GUARD_MODE" "$cn_port"',
                   '1:firewall|1:manual) /usr/sbin/ax6-guard-v2 proxy-check ;;',
                   '/usr/sbin/ax6-guard-event fw4 || return 1'):
        need(code.count(anchor)==1, anchor)
    for forbidden in ('set_firewall', 'revert_firewall', 'change_dnsmasq', 'revert_dnsmasq',
                      'nft add ', 'nft insert ', 'nft delete ', 'nft flush ', 'iptables -t',
                      'ip rule ', 'ip -6 rule ', 'ip route ', 'ip -6 route ', 'tproxy to ',
                      'uci -q commit openclash', 'uci -q commit dhcp', 'skgid == 65534',
                      'kill -9 ', 'openclash_streaming_unlock.lua',
                      'ax6_reload_reassert_tun_policy', 'yaml_openclash_custom_calls'):
        need(forbidden not in code, forbidden)
    dispatch = """      ( ax6_close_fd_if_open 8; ax6_close_fd_if_open 9; ax6_close_fd_if_open 1000
        /usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE" norestart
      ) || exit 1
      [ -s "$RAW_CONFIG_FILE" ] || exit 1"""
    need(code.count(dispatch)==1 and code.count('/usr/share/openclash/openclash.sh "$RAW_CONFIG_FILE"')==1,
         'RT-13 synchronous dispatch')
    profile, = re.findall(r'^ax6_profile\(\)\n\{\n.*?^\}', code, re.M | re.S)
    probe = profile + r"""
small_flash_memory=0 smart_enable=0 en_mode=redir-host enable_udp_proxy=0
router_self_proxy=0 enable_redirect_dns=0 dns_port=7874 proxy_port=7892 http_port=7890
AX6_GUARD_MODE=$1
case "$2" in
    tun) en_mode_tun=tun ;; udp) enable_udp_proxy=1 ;; udp6) enable_v6_udp_proxy=1 ;;
    route) router_self_proxy=1 ;; dns) enable_redirect_dns=1 ;; v6tun) ipv6_mode=2 ;;
    profile) core_type=other ;; auth) OIX_TOKEN=unsupported ;;
esac
ax6_profile
"""
    for mode in ('proxy','redirect','bad'):
        for fault in ('ok','tun','udp','udp6','route','dns','v6tun','profile','auth'):
            r = subprocess.run(['sh', '-c', probe, 'mock', mode, fault], env={'PATH':'/bin:/usr/bin'},
                               capture_output=True, timeout=5)
            need((r.returncode==0)==(mode!='bad' and fault=='ok') and not r.stderr, (mode,fault))


def pinned_init(code):
    need(code.encode()==direct(DELTA/INIT), 'unexpected V2 service')
    need(sha(code.encode())==json.loads(direct(DELTA.parent/'manifest.json'))[INIT][1], 'V2 digest')
    identity(code, 'ax6_define_core', 'ax6proxy', COMMAND, ' || return 1')
    scope(code)


def pins(pairs):
    result = dict(pairs)
    need(len(pairs) == len(result), 'duplicate overlay entry')
    return result


def overlay():
    items = json.loads(direct(DELTA.parent / 'manifest.json'), object_pairs_hook=pins)
    need(set(items) == REQUIRED == {str(p.relative_to(DELTA)) for p in DELTA.rglob('*') if p.is_file()},
         'incomplete OpenClash delta')
    for n, (before, after, mode) in items.items():
        path = DELTA / n
        need((before is None if n == SHARE + 'ax6-stage.rb' else re.fullmatch('[0-9a-f]{64}', before))
             and sha(direct(path)) == after and stat.S_IMODE(path.stat().st_mode) == mode
             and mode == (0o755 if n.startswith(SHARE) or n == INIT else 0o644), n)
    init = (DELTA / INIT).read_text()
    identity(init, 'ax6_define_core', 'ax6proxy', COMMAND, ' || return 1')
    need('/usr/sbin/ax6-guard-event openclash || exit 1' in init
         and '/usr/sbin/ax6-guard-event fw4 || return 1' in init, 'OpenClash missing event gate')
    scope(init)
    return items


def check_package(pkg):
    mod = STAGE['MODULES']
    need(len(set(mod)) == len(mod) and set(('runtime deny lease controller verify_approval full_update update '
         'procd/joint_gate procd/observe procd/service_batch retire/ordered retire/zt_dynamic retire/zt_multi_gate '
         'retire/nss_drain retire/ecm retire/conntrack retire/clearance retire/roster_watch retire/renewal retire/tap retire/sessions generation nft_view kernel_view ingress oc_tx oc_temp oc_ui oc_schedule oc_subscription endpoint/endpoint_gate').split()) <= set(mod), 'runtime module list')
    identity((pkg / 'files/resolver').read_text(), 'start_service', 'ax6dns',
             '/usr/libexec/ax6-guard-exec dns /usr/libexec/ax6-guard-resolver', '')
    need('START=18\n' in (pkg / 'files/service').read_text()
         and '/usr/sbin/ax6-guard-event boot' in (pkg / 'files/service').read_text()
         and not re.search(r'^START=', (pkg / 'files/resolver').read_text(), re.M), 'boot order')
    for name, command in (
            ('ax6-guard-v2', 'exec /usr/bin/python3 -ISB -X no_debug_ranges /usr/lib/ax6-guard/runtime.py "$@"'),
            ('ax6-guard-event', 'exec /usr/sbin/ax6-guard-v2 event "$1"'),
            ('service', 'procd_set_param command /usr/sbin/ax6-guard-v2 monitor')):
        lines = (pkg / 'files' / name).read_text().splitlines()
        need([line.strip() for line in lines].count(command) == 1, name)
    make = (pkg / 'Makefile').read_text()
    need((DEPS | {'libopenssl'}) <= set(re.findall(r'\+([\w-]+)', make)) and 'AX6_R9_ISOLATED' not in make, 'package flags')
    for name, (event, count) in HOOKS.items():
        need(direct(BASE / 'files' / name).decode().count('/usr/sbin/ax6-guard-event ' + event + ' ||') == count, name)
    for path in (pkg / 'files').iterdir():
        run('sh', '-n', path)
    digest, = re.findall(r'^#define CORE_SHA "([0-9a-f]{64})"$', (pkg / 'src/guard-exec.c').read_text(), re.M)
    launcher = (pkg / 'src/guard-exec.c').read_text()
    tx = (pkg / 'runtime/oc_tx.py').read_text()
    rt = (pkg / 'runtime/runtime.py').read_text()
    need(digest == '9cb3180fe12147a5d70b46c40686f692cc8e9a4d88848c8da2dcbaf5908a7eb8'
         and '#define CORE_BUILD_EPOCH 1791776654LL' in launcher
         and launcher.count('if (!core_clock_ok()) return 75;') == 2
         and 'CORE_BUILD_EPOCH = 1791776654' in tx
         and tx.count('    require_clock()') == 8
         and rt.count('    oc_tx.require_clock()') == 2, 'core time admission')
    need('require(verify_approval.wait_supported())' in rt, 'Linux child and clock preflight')
    # Exercise the reviewed reference against synthetic netlink replies.
    # Never import code from a mutable staging or firmware directory.
    need(direct(pkg / 'runtime/retire/tap.py') == direct(TOOLS / 'retire/tap.py'),
         'TAP reader differs from reviewed source')
    run(sys.executable, '-IB', ROOT / 'tests/test-ax6-guard-tap.py')
    need(direct(pkg / 'runtime/retire/sessions.py') == direct(TOOLS / 'retire/sessions.py'),
         'session reader differs from reviewed source')
    run(sys.executable, '-IB', ROOT / 'tests/test-ax6-guard-sessions.py')
    need(direct(pkg / 'runtime/verify_approval.py') == direct(TOOLS / 'verify_approval.py'),
         'verifier differs from reviewed source')
    run(sys.executable, '-IB', ROOT / 'tests/test-ax6-approval-process.py')
    return digest


def inventory(root):
    result = {}
    for path in [root, *root.rglob('*')]:
        need(not path.is_symlink(), path)
        result[path.relative_to(root)] = (path.stat().st_mode, None if path.is_dir() else sha(direct(path)))
    return result


def stable_files():
    # Retain all reviewed, unchanged files from the existing task and LuCI locks.
    for n, h in injector('task-lock')['AFTER'].items():
        if SHARE + n not in REQUIRED:
            yield SHARE + n, 'usr/share/openclash/' + n, h, h
    luci = injector('plugin-luci')
    for _, src, dst, _, h in luci['FILES']:
        if src not in REQUIRED:
            yield ('root/' + dst if dst.startswith('www/') else src), dst, (
                luci['TEMPLATE_AFTER'] if src.endswith('.htm') else h), h


# The root overlay wins over the package during image assembly. Bind both
# copies before compiling and verify the effective script again in squashfs.
ZT_SOURCE = {
    'usr/bin/zerotier-fw4': 'files/usr/bin/zerotier-fw4',
    'etc/init.d/zerotier': 'package-patches/zerotier/ax6-zerotier.init',
}
ZT_FILES = tuple(path for path in ZT_SOURCE if ZT_SOURCE[path].startswith('files/'))


def staged(build, expected, items, core):
    SHELL['verify'](build, 'staged')
    oc = build / 'package/luci-app-openclash'
    need(inventory(expected) == inventory(build / 'package/ax6-guard-net'), 'package staging')
    for n, (_, digest, mode) in items.items():
        need(sha(direct(oc / n)) == digest and stat.S_IMODE((oc / n).stat().st_mode) == mode, n)
    for name, (_, h, _) in WEB.items():
        need(sha(direct(oc / name)) == h and stat.S_IMODE((oc / name).stat().st_mode) == 0o644, name)
    for src, _, digest, _ in stable_files():
        need(sha(direct(oc / src)) == digest, src)
    for path, src in ZT_SOURCE.items():
        need(direct(build / 'feeds/packages/net/zerotier/files' / path) == direct(BASE / src), path)
        if path not in ZT_FILES:
            target = build / 'files' / path
            need(not target.exists() and not target.is_symlink(), 'shadowed package ' + path)
    for name in (*HOOKS, *CUSTOM, *ZT_FILES, 'sbin/vlan-add'):
        need(direct(build / 'files' / name) == direct(BASE / 'files' / name), name)
    need(sha(direct(build / 'files' / CORE)) == core, 'guard-exec core pin')


def elf(data, markers):
    need(64 <= len(data) <= 262144 and data[:7] == b'\x7fELF\x02\x01\x01'
         and struct.unpack_from('<HH', data, 16) == (3, 183), 'AArch64 PIE')
    need(all(token in data for token in markers) and b'/suite/' not in data and b'guard-test-core' not in data,
         'production ELF markers')
    offset, = struct.unpack_from('<Q', data, 32)
    size, count = struct.unpack_from('<HH', data, 54)
    need(size == 56 and 1 <= count <= 64 and offset + size * count <= len(data), 'program headers')
    interp, loads, dynamic, stack, relro = [], [], [], [], []
    for i in range(count):
        kind, flags, start, addr, _, length, _, _ = struct.unpack_from('<IIQQQQQQ', data, offset + size*i)
        need(start + length <= len(data), 'ELF bounds')
        if kind == 1:
            need(flags & 3 != 3, 'writable executable segment')
            loads.append((addr, start, length))
        elif kind == 2:
            for key, value in struct.iter_unpack('<QQ', data[start:start+length]):
                if not key:
                    break
                dynamic.append((key, value))
        elif kind == 3:
            interp.append(data[start:start+length])
        elif kind == 0x6474E551:
            stack.append(flags & 1)
        elif kind == 0x6474E552:
            relro.append(length > 0)
    need(interp == [b'/lib/ld-musl-aarch64.so.1\0'] and stack == [0] and relro == [True], 'loader/NX/RELRO')
    need(not any(k in (15, 29) for k, _ in dynamic)
         and any(k == 24 or k == 30 and v & 8 or k == 0x6FFFFFFB and v & 1 for k, v in dynamic), 'path/NOW')
    strings, = [v for k, v in dynamic if k == 5]
    limit, = [v for k, v in dynamic if k == 10]
    table, = [off + strings - addr for addr, off, length in loads
              if addr <= strings and strings + limit <= addr + length]
    names = [data[table+v:data.index(b'\0', table+v, table+limit)] for k, v in dynamic if k == 1]
    need(sorted(names) == [b'libc.so', b'libgcc_s.so.1'], 'unexpected guard library')


class Squash:
    def __init__(self, path):
        self.path = path
        self.rows = {}
        for line in self.read('-lln').decode().splitlines():
            row = line.split()
            if len(row) >= 6 and row[5].startswith('squashfs-root/'):
                name = row[5].split('/', 1)[1]
                if name in self.rows:
                    self.rows[name] = []  # duplicates are invalid
                else:
                    self.rows[name] = row

    def read(self, flag, *args):
        return subprocess.check_output(['unsquashfs', '-processors', '1', flag, self.path, *args], timeout=35)

    def entry(self, path, mode, target=None):
        row = self.rows.get(path, [])
        need(row[:2] == [mode, '0/0'] and row[6:] == ([] if not target else ['->', target]), path)
        return int(row[2])

    def file(self, path, mode='-rw-r--r--'):
        size = self.entry(path, mode)
        need(0 < size <= 67108864, path)
        data = self.read('-cat', path)
        need(len(data) == size, path)
        return data


def accounts(passwd, group):
    users = [line.split(':') for line in passwd.decode().splitlines()]
    groups = [line.split(':') for line in group.decode().splitlines()]
    for name, uid in [('ax6proxy', '51951'), ('ax6dns', '51952')]:
        owner = [r for r in users if r[0] == name or uid in r[2:4]]
        membership = [r for r in groups if r[0] == name or r[2] == uid or name in r[3].split(',')]
        need(owner == [[name, 'x', uid, uid, name, '/var/run/' + name, '/bin/false']]
             and membership == [[name, 'x', uid, name]], 'identity ' + name)


def packages(data, make):
    installed = {}
    for text in data.decode().strip().split('\n\n'):
        rows = dict(row.split(': ', 1) for row in text.splitlines() if ': ' in row and not row.startswith(' '))
        name = rows.get('Package')
        need(name and name not in installed, 'opkg status')
        installed[name] = rows
    for name in DEPS | {'libopenssl3', 'ax6-guard', 'ax6-guard-net', 'luci-app-openclash'}:
        need(installed[name]['Status'] == 'install ok installed', name)
    guard = installed['ax6-guard-net']
    version, = re.findall(r'^PKG_VERSION:=(.+)$', make, re.M)
    release, = re.findall(r'^PKG_RELEASE:=(\d+)$', make, re.M)
    need(guard['Version'] == version + '-r' + release and guard['Architecture'] == 'aarch64_cortex-a53'
         and (DEPS | {'libopenssl3'}) <= set(guard['Depends'].split(', ')), 'guard version/architecture/dependencies')
    for name, ver in [('kmod-qca-nss-ecm', '6.18.38.13.1.2026.04.03~8c7355b-r22'),
                      ('zerotier', '1.16.2-r3'), ('busybox', '1.38.0-r4'), ('bash', '5.3-r5')]:
        need(installed[name]['Status'] == 'install ok installed' and installed[name]['Version'] == ver, name)
    oc = installed['luci-app-openclash']['Version']
    need(re.fullmatch(r'0\.48\.002(?:-r\d+)?', oc), 'pinned OpenClash template revision')
    return oc.split('-')[0].encode()


def nft_pin(fs, pkg):
    # Verify the actual immutable bytes, not just the package version or SONAME.
    module = direct(pkg / 'runtime/full_update.py')
    pin, = re.findall(rb"^PIN = '([0-9a-f]{64})'$", module, re.M)
    library = fs.file('usr/lib/libnftables.so.1.1.0', '-rwxr-xr-x')
    need(sha(library) == pin.decode('ascii'), 'Guard libnftables PIN mismatch')


def image(fs, build, pkg, items, core):
    nft_pin(fs, pkg)
    runpy.run_path(str(ROOT / "AX6-IPQ/scripts/prepare-dashboard.py"))["check_image"](fs)
    version = packages(fs.file('usr/lib/opkg/status'), (pkg / 'Makefile').read_text())
    accounts(fs.file('etc/passwd'), fs.file('etc/group'))
    crypto = fs.file('usr/lib/libcrypto.so.3')
    need(crypto[:6] == b'\x7fELF\x02\x01' and crypto[18:20] == b'\xb7\x00' and
         all((b'\x00' + api + b'\x00') in crypto for api in (
             b'EVP_PKEY_new_raw_public_key_ex', b'EVP_MD_CTX_new', b'EVP_DigestVerifyInit',
             b'EVP_DigestVerify', b'EVP_PKEY_free', b'EVP_MD_CTX_free')), 'libcrypto ABI names')
    shell_inputs = json.loads(direct(SHELL['INPUT'] / 'inputs.json'))
    profile = 'etc/profile.d/busybox-history-file.sh'
    need(sha(fs.file(profile, '-rwxr-xr-x')) == shell_inputs['files'][SHELL['PROFILE']][1],
         'interactive history profile')
    if build is not None:
        SHELL['verify'](build, 'built')
        for exe in ('bin/busybox', 'bin/bash'):
            source, = (build / 'build_dir').glob('target-*/root-qualcommax/' + exe)
            need(direct(source) == fs.file(exe, '-rwxr-xr-x'), 'shell ' + exe)
    need(b'AX6ECM5' in fs.file('lib/modules/6.18.38/ecm.ko'), 'NSS retire ABI')
    need(b'promote_secondaries' in fs.file('usr/bin/zerotier-one', '-rwxr-xr-x'), 'ZT address handoff')
    for path, service in ZT_SOURCE.items():
        need(fs.file(path, '-rwxr-xr-x') == direct(BASE / service),
             'ZeroTier installed entry ' + path)
    need(fs.file('sbin/vlan-add', '-rwxr-xr-x') == direct(BASE/'files/sbin/vlan-add'), 'VLAN transaction')
    fs.entry('usr/lib/ax6-guard', 'drwx------')
    for n in ('etc', 'etc/openclash', 'etc/openclash/core'):
        fs.entry(n, 'drwxr-xr-x')
    for link in ('S18', 'K10'):
        fs.entry('etc/rc.d/' + link + 'ax6-guard-v2', 'lrwxrwxrwx', '../init.d/ax6-guard-v2')
    need(not any(re.match('etc/rc.d/S[0-9]+ax6-guard-resolver$', n) for n in fs.rows),
         'resolver must not autostart')
    mods = {RUNTIME + n + '.py' for n in STAGE['MODULES']}
    dirs = {RUNTIME + n.split('/')[0] for n in STAGE['MODULES'] if '/' in n}
    need({n for n in fs.rows if n.startswith(RUNTIME)} == mods | dirs, 'runtime tree')
    for n in dirs:
        fs.entry(n, 'drwxr-xr-x')
    for n in sorted(mods):
        need(fs.file(n) == direct(pkg / 'runtime' / n[len(RUNTIME):]), n)
    for n, src in SERVICES.items():
        mode = '-rwx------' if n.startswith('usr/sbin/') else '-rwxr-xr-x'
        need(fs.file(n, mode) == direct(pkg / 'files' / src), n)
    for n, mode in CUSTOM.items():
        need(fs.file(n, mode) == direct(BASE / 'files' / n), n)
    for n in HOOKS:
        need(fs.file(n, '-rwxr-xr-x') == direct(BASE / 'files' / n), n)
    for n, (_, _, mode) in items.items():
        dest = n[5:] if n.startswith('root/') else 'usr/lib/lua/luci/' + n[7:]
        expected = direct(DELTA / n)
        if n in ('luasrc/openclash.lua', 'luasrc/view/openclash/upload.htm'):
            expected = expected.replace(b'@OPENCLASH_VERSION@', version)
        need(fs.file(dest, '-rwxr-xr-x' if mode == 0o755 else '-rw-r--r--') == expected, dest)
    for name, (_, _, h) in WEB.items():
        n = name[5:] if name.startswith('root/') else 'usr/lib/lua/luci/' + name[7:]
        need(sha(fs.file(n, '-rw-r--r--')) == h, n)
    for _, n, _, digest in stable_files():
        need(sha(fs.file(n, '-rwxr-xr-x' if n.endswith('.sh') else '-rw-r--r--')) == digest, n)
    need(sha(fs.file(CORE, '-rwxr-xr-x')) == core, 'image core pin')
    for n, mode, markers in (
            ('usr/sbin/ax6-guard-net', '-rwx------', [b'ax6_guard_net', b'ax6_guard_l2']),
            ('usr/libexec/ax6-guard-exec', '-rwxr-xr-x', [core.encode(), CORE.encode(), b'ax6-guard-resolver'])):
        data = fs.file(n, mode)
        elf(data, markers)
        if build is not None:
            source, = (build / 'build_dir').glob('target-*/root-*/' + n)
            need(source.is_file() and not source.is_symlink() and source.read_bytes() == data, 'build_dir ' + n)
        print('AArch64 PIE NX RELRO NOW', sha(data), n)


def lint():
    diy = (BASE / 'diy.sh').read_text()
    for path, src in ZT_SOURCE.items():
        digest = sha(direct(BASE / src))
        pat = r'^  install_zt_service ' + re.escape(path + ' ' + src) + r' [0-9a-f]{64} ' + digest + '$'
        need(len(re.findall(pat, diy, re.M)) == 1, 'service pin ' + path)
        overlay = BASE / 'files' / path
        need((path in ZT_FILES) == (overlay.exists() or overlay.is_symlink()), path)
    pre = 'python3 -IB "$REPO_ROOT/.github/scripts/verify-ax6-guard-v2.py" pre .'
    stage = 'python3 -IB "$REPO_ROOT/tools/guard-net/stage.py"'
    apply = 'python3 -IB "$SCRIPT_DIR/scripts/prepare-shell-privacy.py" apply .'
    need(diy.count(apply + '\n' + pre + '\n' + stage) == 1 and 'CONFIG_PACKAGE_ax6-guard-net=y' in diy, 'DIY staging order')
    for family in ('NSS', 'IPQ'):
        wf = (ROOT / '.github/workflows' / ('build-AX6-' + family + '.yml')).read_text()
        for line in ('python3 -IB .github/scripts/verify-ax6-guard-v2.py staged openwrt',
                     "grep -qx 'CONFIG_PACKAGE_ax6-guard-net=y' .config",
                     'python3 -IB "$GITHUB_WORKSPACE/AX6-IPQ/scripts/prepare-shell-privacy.py" configured .',
                     'python3 -IB .github/scripts/verify-ax6-guard-v2.py image openwrt "$rootfs"',
                     'python3 -IB tools/guard/verify_image.py image-verify/ax6-guard openwrt/build_dir'):
            need([s.strip() for s in wf.splitlines()].count(line) == 1, family + ': ' + line)


def main(argv):
    mode = argv[0]
    need({'pre': 2, 'staged': 2, 'lint': 1, 'image': 3}.get(mode) == len(argv), 'usage')
    if mode == 'pre':
        check_before(Path(argv[1]).resolve() / 'package/luci-app-openclash')
    else:
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp).resolve() / 'package'
            STAGE['package'](pkg)
            core = check_package(pkg)
            items = overlay()
            if mode == 'lint':
                lint()
            elif mode == 'staged':
                staged(Path(argv[1]).resolve(), pkg, items, core)
            else:
                image(Squash(Path(argv[2]).resolve()), Path(argv[1]).resolve(), pkg, items, core)
    print('AX6 Guard V2', mode, 'PASS')


if __name__ == '__main__':
    main(sys.argv[1:])
