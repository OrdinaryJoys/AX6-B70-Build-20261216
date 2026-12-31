#!/usr/bin/env python3
"""Exercise the real ucode validator and shell watchdog, never a live router."""
import copy
import itertools
import ipaddress
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / 'AX6-IPQ/files/usr/libexec/ax6-openclash-fw-check.uc'
WATCH = ROOT / 'AX6-IPQ/files/usr/sbin/ax6-openclash-fw-health'
UCODE = shlex.split(os.environ.get('AX6_TEST_UCODE', 'ucode'))
SHELL = shlex.split(os.environ.get('AX6_TEST_SHELL', 'sh'))
MODES = ('fake-ip', 'redir-host', 'fake-ip-tun', 'redir-host-tun', 'fake-ip-mix', 'redir-host-mix')
IDENTITY = 'iifname "br-lan" meta iif 12'


def match(key, value):
    left = {'meta': {'key': key}} if '.' not in key else {'payload': dict(zip(('protocol', 'field'), key.split('.')))}
    return {'match': {'op': '==', 'left': left, 'right': value}}


def fixture(mode='fake-ip', v6='1', v6mode='3', udp='1', v6udp='0',
            fakeip_range='198.18.0.1/16', fakeip_range6='fdfe:dcba:9876::1/64',
            router_self_proxy='1', enable_redirect_dns='1'):
    args = [IDENTITY, mode, v6, v6mode, udp, v6udp, fakeip_range, fakeip_range6,
            router_self_proxy, enable_redirect_dns]
    tun, mixed = mode.endswith('-tun'), mode.endswith('-mix')
    mark4 = tun or mixed or udp == '1' or mode == 'fake-ip'
    mark6 = v6 == '1' and (v6udp == '1' or v6mode != '1')
    data = {'fw4': {'nftables': []}, 'rule4': [], 'rule6': [], 'route4': [], 'route6': []}
    data['links_before'] = [{'ifname': 'lo', 'ifindex': 1}, {'ifname': 'br-lan', 'ifindex': 12},
                            {'ifname': 'wan', 'ifindex': 13}, {'ifname': 'utun', 'ifindex': 16}]
    data['links_after'] = copy.deepcopy(data['links_before'])
    items = data['fw4']['nftables']
    for name, kind in [('dstnat', 'nat'), ('mangle_prerouting', 'filter')]:
        items.append({'chain': {'family': 'inet', 'table': 'fw4', 'name': name, 'hook': 'prerouting', 'type': kind}})

    def add(target, chain, family, protocol):
        items.append({'chain': {'family': 'inet', 'table': 'fw4', 'name': target}})
        backend = {'redirect': {'port': 7892}} if chain == 'dstnat' else {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 354}}
        items.append({'rule': {'family': 'inet', 'table': 'fw4', 'chain': target, 'expr': [backend]}})
        for interface in (('br-lan', 'lo') if chain == 'mangle_prerouting' else ('br-lan',)):
            expr = [match('iifname', interface), match('iif' if interface != 'lo' else 'mark', 12 if interface != 'lo' else 354), match('nfproto', family)]
            if protocol:
                expr.append(match('ip.protocol' if family == 'ipv4' else 'ip6.nexthdr', protocol))
            expr += [{'counter': {'packets': 0, 'bytes': 0}}, {'jump': {'target': target}}]
            items.append({'rule': {'family': 'inet', 'table': 'fw4', 'chain': chain, 'expr': expr}})

    if not tun:
        add('openclash', 'dstnat', 'ipv4', 'tcp')
    if mark4:
        add('openclash_mangle', 'mangle_prerouting', 'ipv4', None if tun or mixed else 'udp')
    if v6 == '1' and v6mode in ('1', '3'):
        add('openclash_v6', 'dstnat', 'ipv6', 'tcp')
    if mark6:
        add('openclash_mangle_v6', 'mangle_prerouting', 'ipv6', None)
    for family, needed, tunnel in ((4, mark4, tun or mixed), (6, mark6, v6mode in ('2', '3'))):
        if needed:
            data[f'rule{family}'] = [{'priority': 1888 if tunnel else 32765, 'src': 'all', 'fwmark': '0x162', 'table': '354'}]
            data[f'route{family}'] = [{'dst': 'default', 'dev': 'utun'} if tunnel else {'dst': 'default', 'dev': 'lo', 'type': 'local'}]
            data[f'route{family}'][0]['table'] = 354
    # B80/B-01+B-05: init adds throw routes for every mark4 mode (not TUN only)
    # and skips a throw whenever the fake-ip CIDR overlaps it (B2-01).
    if mark4 and fakeip_range != '0':
        fake_net = ipaddress.ip_network(fakeip_range, strict=False)
        for cidr in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
                     '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'):
            if ipaddress.ip_network(cidr).overlaps(fake_net):
                continue
            data['route4'].append({'type': 'throw', 'dst': cidr, 'table': 354})
    base_mode = 'fake-ip' if mode.startswith('fake-ip') else 'redir-host'
    fake6 = fakeip_range6 not in ('', '0')
    if v6 == '1' and v6mode in ('2', '3') and fake6 and (
            router_self_proxy == '1' or (enable_redirect_dns != '2' and base_mode == 'fake-ip')):
        dst, plen = fakeip_range6.split('/')
        data['rule6'].append({'priority': 1887, 'src': 'all', 'dst': dst, 'dstlen': int(plen),
                              'iif': 'lo', 'table': '354'})
    return args, data

def entries(data):
    return [item['rule'] for item in data['fw4']['nftables'] if 'rule' in item and item['rule']['chain'] in ('dstnat', 'mangle_prerouting')]


class Validator(unittest.TestCase):
    def check(self, args, data, status=0):
        raw = data if isinstance(data, str) else json.dumps(data)
        result = subprocess.run([*UCODE, str(CHECK), *args], input=raw, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)

    def test_all_192_mode_combinations(self):
        for combo in itertools.product(MODES, ('0', '1'), ('0', '1', '2', '3'), ('0', '1'), ('0', '1')):
            with self.subTest(combo=combo):
                self.check(*fixture(*combo))

    def test_all_192_numeric_kernel_canonical_combinations(self):
        for combo in itertools.product(MODES, ('0', '1'), ('0', '1', '2', '3'), ('0', '1'), ('0', '1')):
            args, data = fixture(*combo)
            for rule in entries(data):
                implicit = any(e.get('match', {}).get('left', {}).get('payload') for e in rule['expr'])
                if implicit:
                    rule['expr'] = [e for e in rule['expr'] if e.get('match', {}).get('left', {}).get('meta', {}).get('key') != 'nfproto']
                for expr in rule['expr']:
                    m = expr.get('match', {})
                    m['right'] = {'ipv4': 2, 'ipv6': 10, 'tcp': 6, 'udp': 17}.get(m.get('right'), m.get('right'))
            with self.subTest(combo=combo):
                self.check(args, data)

    def test_dns_jump_is_not_proxy(self):
        args, data = fixture()
        data['fw4']['nftables'] = [item for item in data['fw4']['nftables'] if 'rule' not in item or item['rule']['chain'] not in ('dstnat', 'mangle_prerouting')]
        data['fw4']['nftables'].append({'rule': {'family': 'inet', 'table': 'fw4', 'chain': 'dstnat', 'comment': 'jump openclash', 'expr': [{'jump': {'target': 'openclash_dns_redirect'}}]}})
        self.check(args, data, 1)

    def test_all_192_symbolic_index_combinations(self):
        for combo in itertools.product(MODES, ('0', '1'), ('0', '1', '2', '3'), ('0', '1'), ('0', '1')):
            args, data = fixture(*combo)
            for rule in entries(data):
                for expr in rule['expr']:
                    if expr.get('match', {}).get('left') == {'meta': {'key': 'iif'}}:
                        expr['match']['right'] = 'br-lan'
            with self.subTest(combo=combo):
                self.check(args, data)

    def test_interface_identity_negative_controls(self):
        for mutation in ('missing', 'malformed', 'scalar', 'name-duplicate', 'index-duplicate', 'changed', 'lan-mismatch', 'unknown-symbol', 'numeric-name'):
            args, data = fixture()
            first = next(e['match'] for e in entries(data)[0]['expr'] if e.get('match', {}).get('left') == {'meta': {'key': 'iif'}})
            if mutation == 'missing':
                del data['links_before']
            elif mutation == 'malformed':
                data['links_after'] = [{}]
            elif mutation == 'scalar':
                data['links_after'] = [1]
            elif mutation == 'name-duplicate':
                data['links_before'].append({'ifname': 'br-lan', 'ifindex': 90})
            elif mutation == 'index-duplicate':
                data['links_before'].append({'ifname': 'other', 'ifindex': 12})
            elif mutation == 'changed':
                data['links_after'][1]['ifindex'] = 99
            elif mutation == 'lan-mismatch':
                data['links_before'][1]['ifindex'] = data['links_after'][1]['ifindex'] = 99
            elif mutation == 'unknown-symbol':
                first['right'] = 'vanished'
            else:
                data['links_before'].append({'ifname': '12', 'ifindex': 90})
                data['links_after'] = copy.deepcopy(data['links_before'])
                first['right'] = '12'
            with self.subTest(mutation=mutation):
                self.check(args, data, 2)
        args, data = fixture()
        data['links_after'].reverse()
        self.check(args, data)
        first = next(e['match'] for e in entries(data)[0]['expr'] if e.get('match', {}).get('left') == {'meta': {'key': 'iif'}})
        first['right'] = 'wan'
        self.check(args, data, 1)

    def test_entry_mutations(self):
        args, original = fixture()
        for key, value in [('iif', 99), ('iifname', 'ztabcd'), ('nfproto', 'ipv6'), ('ip.protocol', 'udp')]:
            data = copy.deepcopy(original)
            rule = entries(data)[0]
            for expr in rule['expr']:
                if expr.get('match', {}).get('left') == match(key, value)['match']['left']:
                    expr['match']['right'] = value
            self.check(args, data, 1)
        for mutation in ('unscoped', 'duplicate', 'extra', 'goto', 'lo-unmarked', 'lo-wrong-mark', 'wrong-hook', 'no-backend', 'counter-backend'):
            data = copy.deepcopy(original)
            rule = entries(data)[0]
            if mutation == 'unscoped':
                rule['expr'] = [e for e in rule['expr'] if e.get('match', {}).get('left', {}).get('meta', {}).get('key') not in ('iif', 'iifname')]
            elif mutation in ('duplicate', 'extra'):
                extra = copy.deepcopy(rule)
                if mutation == 'extra':
                    extra['expr'] = [{'jump': {'target': 'openclash'}}]
                data['fw4']['nftables'].append({'rule': extra})
            elif mutation == 'goto':
                rule['expr'][-1] = {'goto': {'target': 'openclash'}}
            elif mutation.startswith('lo-'):
                lo = next(r for r in entries(data) if any(e.get('match', {}).get('right') == 'lo' for e in r['expr']))
                lo['expr'] = [e for e in lo['expr'] if e.get('match', {}).get('left', {}).get('meta', {}).get('key') != 'mark']
                if mutation == 'lo-wrong-mark':
                    lo['expr'].insert(0, match('mark', 355))
            elif mutation == 'wrong-hook':
                data['fw4']['nftables'][0]['chain']['hook'] = 'output'
            else:
                backend = next(item['rule'] for item in data['fw4']['nftables'] if item.get('rule', {}).get('chain') == 'openclash')
                backend['expr'] = [] if mutation == 'no-backend' else [{'counter': {}}, {'return': None}]
            with self.subTest(mutation=mutation):
                # B80/B-04: fw4 base-chain hook/type anomalies are not repairable
                # by an OpenClash reload; classify them as status 2 to avoid a
                # persistent ~6min reload loop.
                self.check(args, data, 2 if mutation == 'wrong-hook' else 1)

    def test_policy_mutations(self):
        for family in (4, 6):
            for mutation in ('absent', 'duplicate', 'priority', 'table', 'mask', 'source', 'not', 'route', 'route-duplicate', 'route-extra'):
                args, data = fixture()
                rules, routes = data[f'rule{family}'], data[f'route{family}']
                if mutation == 'absent':
                    rules.clear()
                elif mutation == 'duplicate':
                    rules.append(copy.deepcopy(rules[0]))
                elif mutation == 'priority':
                    rules[0]['priority'] = 32767
                elif mutation == 'table':
                    rules[0]['table'] = 162
                elif mutation == 'mask':
                    rules[0]['fwmask'] = '0xff'
                elif mutation == 'source':
                    rules[0]['src'] = '192.0.2.0/24'
                elif mutation == 'not':
                    rules[0]['not'] = None
                elif mutation == 'route':
                    routes[0]['dev'] = 'wan'
                elif mutation == 'route-duplicate':
                    routes.append(copy.deepcopy(routes[0]))
                else:
                    routes.append({'dst': 'default', 'table': 354, 'gateway': '192.0.2.1', 'dev': 'wan'})
                with self.subTest(family=family, mutation=mutation):
                    removable = mutation in ('absent', 'priority', 'duplicate') or (family == 6 and mutation == 'route')
                    self.check(args, data, 1 if removable else 2)

    def test_json_and_argument_errors(self):
        args, data = fixture()
        for raw in ('', '{', '{}', '[]', '{"fw4":{"nftables":[]},"rule4":null}'):
            self.check(args, raw, 2)
        for index, value in ((0, 'iifname "wan"; flush ruleset'), (1, 'unknown'), (2, ''), (3, '9'), (4, 'yes'), (5, ''), (6, 'bad'), (7, 'bad'), (8, '9'), (9, '9')):
            changed = args[:]
            changed[index] = value
            self.check(changed, data, 2)

    def test_nft_singleton_sets_and_ip_full_mask(self):
        args, data = fixture()
        for rule in entries(data):
            for expr in rule['expr']:
                if 'match' in expr:
                    expr['match']['right'] = {'set': [expr['match']['right']]}
        for family in (4, 6):
            data[f'rule{family}'][0]['fwmask'] = '0xffffffff'
            data[f'rule{family}'][0]['table'] = 354
        self.check(args, data)

    def test_upstream_ipv6_tcp_implies_family(self):
        args, data = fixture()
        rule = next(r for r in entries(data) if r['expr'][-1]['jump']['target'] == 'openclash_v6')
        rule['expr'] = [e for e in rule['expr'] if e.get('match', {}).get('left', {}).get('meta', {}).get('key') != 'nfproto']
        self.check(args, data)
        rule['expr'][2]['match']['right'] = 'udp'
        self.check(args, data, 1)

    def test_other_route_tables_and_linkdown(self):
        args, data = fixture()
        data['route4'].append({'dst': 'default', 'table': 'main', 'gateway': '192.0.2.1', 'dev': 'wan'})
        self.check(args, data)
        data['route4'][0]['flags'] = ['linkdown']
        self.check(args, data, 2)


    def test_fakeip6_canonicalization_and_bare_prefix(self):
        args, data = fixture()
        data['rule6'][1]['dst'] = 'FDFE:DCBA:9876:0:0:0:0:1'
        self.check(args, data)
        bare = args[:]
        bare[7] = 'fdfe:dcba:9876::1'
        bare_data = copy.deepcopy(data)
        bare_data['rule6'][1].pop('dstlen', None)
        self.check(bare, bare_data)
        wrong = args[:]
        wrong[7] = 'fdfe:dcba:9876:2::1/64'
        self.check(wrong, data, 1)  # stale owned 1887 is repairable (B-09)

    def test_fakeip6_not_null_is_ambiguous(self):
        args, data = fixture()
        data['rule6'][1]['not'] = None
        self.check(args, data, 2)

    def test_nontun_duplicate_limit(self):
        args, data = fixture()
        data['rule4'] = [data['rule4'][0], data['rule4'][0], data['rule4'][0]]
        self.check(args, data, 2)

    def test_fakeip6_mapped_and_zone_rejected(self):
        args, data = fixture()
        for value in ('::ffff:192.0.2.1/128', 'fe80::1%eth0/64'):
            changed = args[:]
            changed[7] = value
            self.check(changed, data, 2)

    def test_single_wrong_tun_route_is_repairable(self):
        args, data = fixture('fake-ip-tun')
        data['route4'][0]['dev'] = 'wan'
        self.check(args, data, 1)

    def test_single_wrong_tun_route_with_gateway_is_repairable(self):
        args, data = fixture('fake-ip-tun')
        data['route4'][0]['gateway'] = '192.0.2.1'
        self.check(args, data, 1)


    def test_non_tun_throw_required_for_mark4_modes(self):
        for kwargs, required in (({'mode': 'fake-ip', 'udp': '1'}, True),
                                 ({'mode': 'fake-ip', 'udp': '0'}, True),
                                 ({'mode': 'redir-host', 'udp': '1'}, True),
                                 ({'mode': 'redir-host', 'udp': '0'}, False),
                                 ({'mode': 'fake-ip-mix'}, True),
                                 ({'mode': 'fake-ip-tun'}, True)):
            with self.subTest(**kwargs):
                args, data = fixture(**kwargs)
                self.check(args, data)
                if required:
                    data['route4'] = [r for r in data['route4'] if not
                                      (r.get('type') == 'throw' and r.get('dst') == '10.0.0.0/8')]
                    self.check(args, data, 1)

    def test_fakeip_cidr_overlap_semantics(self):
        # Any overlap with a throw CIDR skips that throw so the table-354
        # default route (utun/tproxy) remains the longest match for fake IPs.
        for fake, skipped in (('10.0.0.1/16', '10.0.0.0/8'),
                              ('10.0.0.1/32', '10.0.0.0/8'),
                              ('172.17.0.1/16', '172.16.0.0/12'),
                              ('192.168.1.1/24', '192.168.0.0/16')):
            with self.subTest(fake=fake):
                args, data = fixture(fakeip_range=fake)
                self.check(args, data)
                self.assertFalse(any(r.get('type') == 'throw' and r.get('dst') == skipped
                                     for r in data['route4']), (fake, skipped))
        # A non-overlapping fake range keeps every throw.
        args, data = fixture(fakeip_range='198.18.0.1/16')
        self.check(args, data)
        self.assertEqual(len([r for r in data['route4'] if r.get('type') == 'throw']), 7)

    def test_invalid_ipv4_cidr_rejected(self):
        args, data = fixture()
        for value in ('999.999.999.999/16', '198.18.0.1/33', '198.18.0.1/abc', '198.18.0.1.2/16', '010.0.0.1/8', '10.0.0.1/08', '10.0.0.1/016'):
            changed = args[:]
            changed[6] = value
            self.check(changed, data, 2)

    def test_raw0_requires_all_throws(self):
        args, data = fixture()
        args = args[:]
        args[6] = '0'
        self.check(args, data)
        data['route4'] = [r for r in data['route4'] if not
                          (r.get('type') == 'throw' and r.get('dst') == '10.0.0.0/8')]
        self.check(args, data, 1)

    def test_extra_rule_selectors_rejected(self):
        args, data = fixture()
        for key, value in (('ipproto', 'tcp'), ('sport', 443), ('dport', 443),
                           ('tos', 16), ('uidrange', '0-0'), ('suppress_prefixlength', 0),
                           ('realms', '1')):
            with self.subTest(key=key):
                changed = copy.deepcopy(data)
                changed['rule4'][0][key] = value
                self.check(args, changed, 2)
        for key, value in (('ipproto', 'tcp'), ('sport', 443), ('tos', 16),
                           ('uidrange', '0-0'), ('iifname', 'wan')):
            with self.subTest(fake6_key=key):
                changed = copy.deepcopy(data)
                f6 = next(r for r in changed['rule6'] if r.get('priority') == 1887)
                f6[key] = value
                self.check(args, changed, 2)

    def test_dead_flags_and_bad_throw_shape_rejected(self):
        args, data = fixture()
        changed = copy.deepcopy(data)
        changed['route4'][0]['flags'] = ['dead']
        self.check(args, changed, 2)
        changed = copy.deepcopy(data)
        changed['route6'][0]['flags'] = ['dead']
        self.check(args, changed, 2)
        for mutation in ({'flags': ['linkdown']}, {'gateway': '192.0.2.1'}, {'nexthops': [{'gateway': '192.0.2.1'}]}):
            with self.subTest(throw=mutation):
                changed = copy.deepcopy(data)
                th = next(r for r in changed['route4'] if r.get('type') == 'throw')
                th.update(mutation)
                self.check(args, changed, 2)

    def test_non_tun_ipv6_duplicate_and_priority(self):
        args, data = fixture(v6mode='0', v6udp='1')
        self.check(args, data)
        rule = copy.deepcopy(data['rule6'][0])
        data['rule6'] = [rule, copy.deepcopy(rule)]
        self.check(args, data, 1)
        data['rule6'].append(copy.deepcopy(rule))
        self.check(args, data, 2)
        data['rule6'] = [copy.deepcopy(rule), copy.deepcopy(rule)]
        data['rule6'][0]['priority'] = 32767
        self.check(args, data, 1)

    def test_priority_before_duplicate_order(self):
        args, data = fixture()
        data['rule4'] = [copy.deepcopy(data['rule4'][0]) for _ in range(3)]
        data['rule4'][0]['priority'] = 32767
        self.check(args, data, 2)
        args, data = fixture('fake-ip-tun')
        data['rule4'] = [copy.deepcopy(data['rule4'][0]) for _ in range(3)]
        data['rule4'][0]['priority'] = 32767
        self.check(args, data, 1)

    def test_r15_masked_ipv6_prefix_comparison(self):
        # RT-UC-01: kernel canonicalizes fdfe:dcba:9876::1/64 as fdfe:dcba:9876::/64
        args, data = fixture(fakeip_range6='fdfe:dcba:9876::1/64')
        f6 = next(r for r in data['rule6'] if r.get('priority') == 1887)
        f6['dst'] = 'fdfe:dcba:9876::'
        self.check(args, data, 0)
        # Distinct /64 prefix must still fail as stale (status 1)
        f6['dst'] = 'fdfe:dcba:9877::'
        self.check(args, data, 1)

    def test_r15_rejects_vmap_bypass(self):
        args, data = fixture()
        data['fw4']['nftables'].append({
            'rule': {
                'family': 'inet', 'table': 'fw4', 'chain': 'dstnat',
                'expr': [{
                    'map': {
                        'key': {'meta': {'key': 'iifname'}},
                        'data': {'set': [['wan', {'jump': {'target': 'openclash'}}]]}
                    }
                }]
            }
        })
        self.check(args, data, 1)

    def test_r15_rejects_dead_redirect_after_unconditional_return(self):
        args, data = fixture()
        items = data['fw4']['nftables']
        idx = next(i for i, item in enumerate(items)
                   if item.get('rule', {}).get('chain') == 'openclash')
        items.insert(idx, {
            'rule': {'family': 'inet', 'table': 'fw4', 'chain': 'openclash',
                     'expr': [{'counter': {}}, {'return': None}]}
        })
        self.check(args, data, 1)

    def test_r15_accepts_meta_l4proto(self):
        args, data = fixture(mode='redir-host', v6='0', udp='0')
        rule = entries(data)[0]
        for expr in rule['expr']:
            if expr.get('match', {}).get('left') == {'payload': {'protocol': 'ip', 'field': 'protocol'}}:
                expr['match']['left'] = {'meta': {'key': 'l4proto'}}
        self.check(args, data, 0)


class Watchdog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ax6-fw-health-')
        self.root = Path(self.tmp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + ':' + os.environ['PATH'], MOCK_ROOT=str(self.root))
        self.env.update({f'AX6_FW_{key}': str(self.bin / value) for key, value in [('UCI', 'uci'), ('NFT', 'nft'), ('IP', 'ip'), ('UCODE', 'ucode'), ('PIDOF', 'pidof')]})
        self.env.update(AX6_FW_INIT=str(self.root / 'init'), AX6_FW_SCOPE=str(self.bin / 'scope'), AX6_FW_CHECK=str(CHECK), AX6_FW_STATE=str(self.root / 'state'), AX6_FW_UPTIME=str(self.root / 'uptime'), AX6_FW_EFFECTIVE_STATE=str(self.root / 'effective.state'))
        self.write('uptime', '1000.00 900.00\n')
        self.write('config', 'config openclash\n')
        self.write('scope', IDENTITY + '\n')
        self.write('settings', json.dumps(dict(zip(('enable', 'en_mode', 'ipv6_enable', 'ipv6_mode', 'enable_udp_proxy', 'enable_v6_udp_proxy', 'fakeip_range', 'fakeip_range6', 'router_self_proxy', 'enable_redirect_dns'), ('1', 'fake-ip', '1', '3', '1', '0', '198.18.0.1/16', 'fdfe:dcba:9876::1/64', '1', '1')))))
        self.write('snapshot', json.dumps(fixture()[1]))
        self.script('uci', '''import json,os,pathlib,sys
p=pathlib.Path(os.environ['MOCK_ROOT'])
if (p/'uci-fail').exists(): sys.exit(1)
if sys.argv[2]=='export': print((p/'config').read_text()); sys.exit(0)
v=json.loads((p/'settings').read_text()).get(sys.argv[3].split('.')[-1])
if v is None: sys.exit(1)
print(v)
''')
        self.script('nft', '''import json,os,pathlib,sys
p=pathlib.Path(os.environ['MOCK_ROOT'])
if (p/'nft-fail').exists(): sys.exit(1)
print(json.dumps(json.loads((p/'snapshot').read_text())['fw4']))
''')
        self.script('ip', '''import json,os,pathlib,sys
p=pathlib.Path(os.environ['MOCK_ROOT'])
if (p/'ip-fail').exists(): sys.exit(1)
if sys.argv[1:]==['-j','link','show']:
 n=int((p/'link-calls').read_text()) if (p/'link-calls').exists() else 0
 (p/'link-calls').write_text(str(n+1))
 data=json.loads((p/'snapshot').read_text())['links_before']
 if (p/'link-race').exists() and n%2: data[1]['ifindex']=99
 print(json.dumps(data)); sys.exit(0)
assert sys.argv[1]=='-j' and sys.argv[2] in ('-4','-6')
if sys.argv[3]=='route': assert sys.argv[5:] == ['table','all']
print(json.dumps(json.loads((p/'snapshot').read_text())[sys.argv[3]+sys.argv[2][1:]]))
''')
        self.script('scope', '''import os,pathlib,sys
p=pathlib.Path(os.environ['MOCK_ROOT'])
if (p/'scope-fail').exists(): sys.exit(1)
print((p/'scope').read_text(),end='')
''')
        self.script('pidof', '''import os,pathlib,sys
sys.exit(int((pathlib.Path(os.environ['MOCK_ROOT'])/'core-stopped').exists()))
''')
        self.script('sleep', '''import os,pathlib
p=pathlib.Path(os.environ['MOCK_ROOT'])
if (p/'during-sleep').exists(): exec((p/'during-sleep').read_text())
''')
        self.script('logger', 'import sys\n')
        self.script('flock', '''import os,pathlib,sys
sys.exit(int((pathlib.Path(os.environ['MOCK_ROOT'])/'lock-busy').exists()))
''')
        (self.bin / 'ucode').write_text('#!/bin/sh\nexec ' + shlex.join(UCODE) + ' "$@"\n')
        (self.bin / 'ucode').chmod(0o755)
        markers = ['# AX6 proxy ingress scope v1 begin', 'ax6_proxy_apply_firewall() { :; }', '# AX6 DNS ingress scope v1 begin', '# AX6 R-11 v2', '# ax6-openclash-zerotier-bypass', 'ax6_reload_reassert_tun_policy', '# "${AX6_FW_HEALTH_BIN:-/usr/sbin/ax6-openclash-fw-health}" --probe']
        markers.append("""ax6_define_core()
{
   procd_set_param command /usr/libexec/ax6-guard-exec proxy /etc/openclash/core/clash_meta -d /tmp/ax6-openclash/runtime -f /tmp/ax6-openclash/config.yaml || return 1
   procd_set_param user ax6proxy || return 1
   procd_set_param group ax6proxy || return 1
   procd_set_param no_new_privs 1 || return 1
}""")
        code = WATCH.read_text()
        self.assertEqual(code.count('/usr/sbin/ax6-guard-event'), 1)
        self.assertIn('/usr/sbin/ax6-guard-event fw4 || exit 2', code)
        self.write('watch', code.replace('/usr/sbin/ax6-guard-event', '"$MOCK_ROOT/bin/event"'))
        self.script('event', """import os,pathlib,sys
p = pathlib.Path(os.environ['MOCK_ROOT'])
if sys.argv[1:] != ['fw4']: sys.exit(2)
with (p/'events').open('a') as f: f.write('fw4\\n')
sys.exit((p/'event-fail').exists())
""")
        self.write('init', '#!/bin/sh\n' + '\n'.join(markers) + '\nf() {\n' + '      ax6_proxy_apply_firewall || return $?\n' * 4 + '}\n' + '''printf '%s\\n' "$*" >> "$MOCK_ROOT/reloads"
[ ! -f "$MOCK_ROOT/reload-fail" ] || exit 1
[ ! -f "$MOCK_ROOT/repaired" ] || cp "$MOCK_ROOT/repaired" "$MOCK_ROOT/snapshot"
''')
        (self.root / 'init').chmod(0o755)

    def check(self, args, data, status=0):
        raw = data if isinstance(data, str) else json.dumps(data)
        result = subprocess.run([*UCODE, str(CHECK), *args], input=raw, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        (self.root / name).write_text(text)

    def write_state(self, **overrides):
        state = dict(en_mode='fake-ip', ipv6_enable='1', ipv6_mode='3',
                     enable_udp_proxy='1', enable_v6_udp_proxy='0',
                     fakeip_range='198.18.0.1/16', fakeip_range6='fdfe:dcba:9876::1/64',
                     fake_ip_range6_enable='1', router_self_proxy='1',
                     enable_redirect_dns='1')
        state.update(overrides)
        self.write('effective.state', ''.join(f'{k}={v}\n' for k, v in state.items()))

    def script(self, name, text):
        path = self.bin / name
        path.write_text('#!' + os.path.realpath(os.sys.executable) + '\n' + text)
        path.chmod(0o755)

    def run_watch(self, status=0, probe=False):
        result = subprocess.run([*SHELL, str(self.root / 'watch'), *(['--probe'] if probe else [])], env=self.env, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result

    def broken(self):
        args, data = fixture()
        data['fw4']['nftables'].remove(next(item for item in data['fw4']['nftables'] if item.get('rule') in entries(data)))
        self.write('snapshot', json.dumps(data))

    def test_missing_tun_policy_is_auto_repaired(self):
        for mode, family in (('fake-ip', 'route6'), ('fake-ip-tun', 'route4')):
            with self.subTest(mode=mode, family=family):
                args, data = fixture(mode)
                data[family].clear()
                self.write('snapshot', json.dumps(data))
                self.write('repaired', json.dumps(fixture(mode)[1]))
                settings = json.loads((self.root / 'settings').read_text())
                settings['en_mode'] = mode
                self.write('settings', json.dumps(settings))
                self.run_watch()
                self.assertEqual((self.root / 'reloads').read_text(), 'reload manual\n')
                self.tearDown()
                self.setUp()

    def _assert_auto_repaired(self, mode, mutate):
        args, data = fixture(mode)
        mutate(data)
        self.write('snapshot', json.dumps(data))
        self.write('repaired', json.dumps(fixture(mode)[1]))
        settings = json.loads((self.root / 'settings').read_text())
        settings['en_mode'] = mode
        self.write('settings', json.dumps(settings))
        self.run_watch()
        self.assertEqual((self.root / 'reloads').read_text(), 'reload manual\n')

    def test_published_effective_state_overrides_uci(self):
        args, data = fixture('fake-ip-tun')
        self.write('snapshot', json.dumps(data))
        self.write_state(en_mode='fake-ip-tun')
        self.run_watch(probe=True)

    def test_state_fake6_disable_overrides_uci(self):
        args, data = fixture()
        data['rule6'] = [r for r in data['rule6'] if r.get('priority') != 1887]
        self.write('snapshot', json.dumps(data))
        self.write_state(fake_ip_range6_enable='0', fakeip_range6='2001:2::1/64')
        self.run_watch(probe=True)

    def test_missing_tun_throw_route_is_auto_repaired(self):
        def drop_throw(data):
            data['route4'] = [r for r in data['route4'] if not
                              (r.get('type') == 'throw' and r.get('dst') == '10.0.0.0/8')]
        self._assert_auto_repaired('fake-ip-tun', drop_throw)

    def test_missing_non_tun_throw_route_is_auto_repaired(self):
        def drop_throw(data):
            data['route4'] = [r for r in data['route4'] if not
                              (r.get('type') == 'throw' and r.get('dst') == '10.0.0.0/8')]
        self._assert_auto_repaired('fake-ip', drop_throw)

    def test_stale_owned_1887_is_repairable_but_foreign_is_not(self):
        args, data = fixture()
        stale = copy.deepcopy(next(r for r in data['rule6'] if r.get('priority') == 1887))
        stale['dst'] = 'fd00::1'; stale['dstlen'] = 64
        data['rule6'].append(stale)
        self.check(args, data, 1)       # stale owned 1887: repairable
        foreign = copy.deepcopy(stale); foreign['sport'] = '12345'
        data['rule6'] = [r for r in data['rule6'] if r is not stale] + [foreign]
        self.check(args, data, 2)       # foreign 1887: not auto-repairable

    def test_missing_fakeip6_rule_is_auto_repaired(self):
        def drop_1887(data):
            data['rule6'] = [r for r in data['rule6'] if r.get('priority') != 1887]
        self._assert_auto_repaired('fake-ip', drop_1887)

    def test_ambiguous_tun_policy_not_auto_repaired(self):
        args, data = fixture()
        data['rule6'][0]['table'] = '162'
        self.write('snapshot', json.dumps(data))
        self.run_watch(2)
        self.no_reload()

    def test_utun_missing_not_auto_repaired(self):
        args, data = fixture()
        for key in ('links_before', 'links_after'):
            data[key] = [l for l in data[key] if l['ifname'] != 'utun']
        self.write('snapshot', json.dumps(data))
        self.run_watch(2)
        self.no_reload()

    def no_reload(self):
        self.assertFalse((self.root / 'reloads').exists())

    def test_healthy_readonly_probe_and_cron(self):
        self.run_watch(probe=True)
        self.run_watch()
        self.no_reload()
        self.assertFalse((self.root / 'state').exists())

    def test_probe_missing_is_readonly(self):
        self.broken()
        self.run_watch(1, probe=True)
        self.no_reload()
        self.assertFalse((self.root / 'state').exists())

    def test_symbolic_snapshot_and_link_race(self):
        args, data = fixture()
        for rule in entries(data):
            for expr in rule['expr']:
                if expr.get('match', {}).get('left') == {'meta': {'key': 'iif'}}:
                    expr['match']['right'] = 'br-lan'
        self.write('snapshot', json.dumps(data))
        self.run_watch(probe=True)
        self.write('link-race', '')
        self.run_watch(2)
        self.no_reload()
        self.assertFalse((self.root / 'state').exists())

    def test_guard_rejection_prevents_reload(self):
        self.broken()
        self.write('event-fail', '')
        self.run_watch(2)
        self.assertEqual((self.root / 'events').read_text(), 'fw4\n')
        self.no_reload()

    def test_privileged_or_duplicate_core_rejected(self):
        init = (self.root / 'init').read_text()
        for replacement in ('user root', 'user ax6proxy || return 1\n   procd_append_param user root'):
            self.write('init', init.replace('user ax6proxy', replacement))
            self.run_watch(2, probe=True)
            self.no_reload()

    def test_actual_composed_init_contract_when_supplied(self):
        init_path = Path(os.environ.get('AX6_TEST_INIT') or (
            ROOT / 'AX6-IPQ/openclash-v2/delta/root/etc/init.d/openclash'
        ))
        init = init_path.read_text()
        self.write('init', init)
        if '# AX6 Guard V2 native ingress' in init:
            # Only the test copy dispatches to the synthetic policy check.
            code = (self.root / 'watch').read_text()
            self.assertEqual(code.count('/usr/sbin/ax6-guard-v2 proxy-check && return 0'), 1)
            self.write('watch', code.replace('/usr/sbin/ax6-guard-v2 proxy-check && return 0',
                                             '"$MOCK_ROOT/bin/verify" proxy-check && return 0'))
            self.script('verify', '''import os,pathlib,sys
p = pathlib.Path(os.environ['MOCK_ROOT'])
if sys.argv[1:] != ['proxy-check']: sys.exit(2)
with (p/'verified').open('a') as f: f.write('1')
sys.exit((p/'guard-fail').exists())
''')
            self.run_watch(status=2, probe=True)
            settings = json.loads((self.root / 'settings').read_text())
            for mode in ('proxy', 'redirect'):
                settings['ax6_guard_mode'] = mode
                self.write('settings', json.dumps(settings))
                self.run_watch(probe=True)
                self.write('guard-fail', '1')
                self.run_watch(status=2, probe=True)
                (self.root / 'guard-fail').unlink()
            self.write('init', init.replace('group ax6proxy', 'group root'))
            self.run_watch(status=2, probe=True)
            self.assertEqual((self.root / 'verified').read_text(), '1111')
        else:
            self.run_watch(probe=True)
        self.no_reload()

    def test_disabled_or_core_stopped(self):
        for flag in ('disable', 'core-stopped'):
            if flag == 'disable':
                settings = json.loads((self.root / 'settings').read_text())
                settings['enable'] = '0'
                self.write('settings', json.dumps(settings))
            else:
                self.write(flag, '')
            self.run_watch(3, probe=True)
            self.run_watch()
            self.no_reload()

    def test_unverifiable_never_repairs(self):
        for flag in ('uci-fail', 'ip-fail', 'nft-fail', 'scope-fail'):
            self.write(flag, '')
            self.run_watch(2)
            self.no_reload()
            (self.root / flag).unlink()
        self.write('init', '#!/bin/sh\nexit 0\n')
        self.run_watch(2)
        self.no_reload()

    def test_wait_window_state_changes(self):
        for action, status in (("(p/'snapshot').write_text((p/'repaired').read_text())", 0),
                               ("(p/'core-stopped').touch()", 0),
                               ("(p/'scope').write_text('iifname \\\"br-lan\\\" meta iif 13\\n')", 2),
                               ("(p/'config').write_text('changed')", 2),
                               ("(p/'init').write_text('#!/bin/sh\\nexit 0\\n')", 2)):
            with self.subTest(action=action):
                try:
                    self.broken()
                    self.write('repaired', json.dumps(fixture()[1]))
                    self.write('during-sleep', action)
                    self.run_watch(status)
                    self.no_reload()
                finally:
                    self.tearDown()
                    self.setUp()

    def test_repair_and_cooldown(self):
        self.broken()
        self.write('repaired', json.dumps(fixture()[1]))
        self.run_watch()
        self.assertEqual((self.root / 'reloads').read_text(), 'reload manual\n')
        self.assertEqual((self.root / 'state/last-attempt').read_text(), '1000\n')
        self.broken()
        self.run_watch()
        self.assertEqual((self.root / 'reloads').read_text(), 'reload manual\n')
        self.write('uptime', '1301.00 999.00\n')
        self.run_watch()
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 2)

    def test_repair_attempt_cap_and_fingerprint_reset(self):
        self.broken()
        self.write('reload-fail', '')
        # Three failed attempts (reload-fail keeps state unhealthy).
        for uptime in ('1000.00 900.00\n', '1301.00 900.00\n', '1602.00 900.00\n'):
            self.write('uptime', uptime)
            self.run_watch(1)
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 3)
        self.assertEqual((self.root / 'state/repair-attempts').read_text().strip(), '3')
        # Same fingerprint: the fourth run must not reload again.
        self.write('uptime', '1903.00 900.00\n')
        self.run_watch(2)
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 3)
        # Changing the config fingerprint resets the counter and allows one new attempt.
        self.write('config', 'config openclash\n# changed\n')
        self.write('uptime', '2204.00 900.00\n')
        self.run_watch(1)
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 4)
        # A successful repair clears the repair attempt state.
        (self.root / 'reload-fail').unlink()
        self.write('repaired', json.dumps(fixture()[1]))
        self.write('uptime', '2505.00 900.00\n')
        self.run_watch()
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 5)
        self.assertFalse((self.root / 'state/repair-attempts').exists())
        self.assertFalse((self.root / 'state/repair-fingerprint').exists())

    def test_repair_attempt_fingerprint_change_resets_partial(self):
        self.broken()
        self.write('reload-fail', '')
        self.run_watch(1)  # attempts=1, fp old
        self.write('config', 'config openclash\n# changed\n')
        self.write('uptime', '1301.00 900.00\n')
        self.run_watch(1)  # fingerprint changed with attempts<MAX -> reset then attempt 1
        self.assertEqual((self.root / 'state/repair-attempts').read_text().strip(), '1')
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 2)

    def test_repair_state_cleared_when_recheck_recovers(self):
        self.broken()
        self.write('reload-fail', '')
        self.run_watch(1)  # attempts=1
        self.write('repaired', json.dumps(fixture()[1]))
        self.write('during-sleep', "(p/'snapshot').write_text((p/'repaired').read_text())")
        self.write('uptime', '1301.00 900.00\n')
        self.run_watch(0)  # post-sleep probe recovers
        self.assertFalse((self.root / 'state/repair-attempts').exists())
        self.assertFalse((self.root / 'state/repair-fingerprint').exists())

    def test_state_generation_pending_defers_repair(self):
        args, data = fixture()
        self.write('snapshot', json.dumps(data))
        self.write('uptime', '1000.00 900.00\n')
        self.write_state()
        p = self.root / 'effective.state'
        p.write_text(p.read_text() + 'generation=gen-a\napplied=gen-old\npublished_at=1000\n')
        self.run_watch(2, probe=True)   # pending generation: UNVERIFIED, no repair
        self.no_reload()
        p.write_text(p.read_text().replace('applied=gen-old', 'applied=gen-a'))
        self.run_watch(probe=True)      # applied catches up -> normal PASS
        self.no_reload()

    def test_only_owner_probes_pending_fw4_state(self):
        self.write_state()
        p = self.root/'effective.state'
        p.write_text(p.read_text() + 'generation=gen-a\napplied=\npublished_at=999\nrequest_id=own\nowner=reload\n')
        self.run_watch(2, probe=True)
        self.env['AX6_FW_PROBE_REQUEST'] = 'other'
        self.run_watch(2, probe=True)
        self.env['AX6_FW_PROBE_REQUEST'] = 'own'
        self.run_watch(0, probe=True)
        self.broken()
        self.run_watch(1, probe=True)
        self.run_watch(2)
        p.write_text(p.read_text().replace('owner=reload', 'owner=start'))
        self.run_watch(2, probe=True)
        self.assertFalse((self.root/'reloads').exists())

    def test_zero_uptime_and_damaged_pending_clock(self):
        self.write_state()
        p = self.root/'effective.state'
        orig = p.read_text()
        for now, pub in [('119','0'), ('10','11'), ('200','01'), ('x','5'), ('100','bad'), ('300','')]:
            self.write('uptime', now + '.00 0.00\n')
            p.write_text(orig + f'generation=gen-a\napplied=\npublished_at={pub}\n')
            self.run_watch(2, probe=True)
            self.no_reload()

    def test_state_generation_pending_expires(self):
        args, data = fixture()
        self.broken()
        self.write('uptime', '1121.00 900.00\n')
        self.write_state()
        p = self.root / 'effective.state'
        p.write_text(p.read_text() + 'generation=gen-a\napplied=gen-old\npublished_at=1000\n')
        self.run_watch(1)               # older than 120s: normal repair path allowed
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 1)

    def test_repair_cap_survives_state_republish(self):
        self.broken()
        self.write('reload-fail', '')
        self.write_state()
        p = self.root / 'effective.state'
        p.write_text(p.read_text() + 'generation=gen-fixed\napplied=gen-fixed\npublished_at=1000\n')
        for uptime, pub in (('1000.00 900.00\n', '1000'), ('1301.00 900.00\n', '1301'), ('1602.00 900.00\n', '1602')):
            self.write('uptime', uptime)
            st = p.read_text()
            import re as _re
            p.write_text(_re.sub(r'^published_at=.*$', 'published_at=' + pub, st, flags=_re.M))
            self.run_watch(1)
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 3)
        self.assertEqual((self.root / 'state/repair-attempts').read_text().strip(), '3')
        # republish changes published_at only; same generation must stay stuck
        self.write('uptime', '1903.00 900.00\n')
        st = p.read_text(); import re as _re
        p.write_text(_re.sub(r'^published_at=.*$', 'published_at=1903', st, flags=_re.M))
        self.run_watch(2)
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 3)

    def test_repair_missing_fingerprint_does_not_stick(self):
        self.broken()
        self.write('reload-fail', '')
        (self.root / 'state').mkdir(exist_ok=True)
        self.write('state/repair-attempts', '3\n')
        # no repair-fingerprint; old code would treat attempts>=MAX as stuck forever
        self.run_watch(1)
        self.assertEqual((self.root / 'state/repair-attempts').read_text().strip(), '1')
        self.assertTrue((self.root / 'state/repair-fingerprint').exists())
        self.assertEqual(len((self.root / 'reloads').read_text().splitlines()), 1)

    def test_reload_or_postverification_failure(self):
        for reload_failure in (False, True):
            self.broken()
            if reload_failure:
                self.write('reload-fail', '')
            self.run_watch(1)
            self.assertEqual((self.root / 'reloads').read_text(), 'reload manual\n')
            self.assertTrue((self.root / 'state/last-attempt').exists())
            self.tearDown()
            self.setUp()

    def test_lock_busy_or_corrupt_cooldown(self):
        self.broken()
        self.write('lock-busy', '')
        self.run_watch()
        self.no_reload()
        (self.root / 'lock-busy').unlink()
        self.write('state/last-attempt', 'invalid\n')
        self.run_watch(2)
        self.no_reload()

    def test_real_flock_excludes_second_owner(self):
        import fcntl
        flock = shutil.which('flock', path=os.environ['PATH'])
        self.broken()
        state = self.root / 'state'
        state.mkdir()
        if flock:
            (self.bin / 'flock').unlink()
        else:
            # On macOS hosts without util-linux flock, exercise real kernel fcntl.flock(2)
            # across a separate child OS process so this test never silently skips.
            self.script('flock', '''import fcntl, os, sys
fd = int(sys.argv[2]) if sys.argv[1] == '-n' else int(sys.argv[1])
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
''')
        with (state / 'lock').open('w') as owner:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.run_watch()
            self.no_reload()


if __name__ == '__main__':
    unittest.main(verbosity=2)
