// Pure snapshot validator. No subprocesses, firewall/config writes or reloads.
import { stdin, stderr } from 'fs';

function fail(message, status) {
	stderr.write(`AX6 ingress check: ${message}\n`);
	exit(status);
}

function number(value) {
	if (type(value) == 'int') return value;
	if (type(value) != 'string' || !match(value, /^(0x[0-9a-fA-F]+|[0-9]+)$/)) return null;
	return int(value, match(value, /^0x/) ? 16 : 10);
}

function scalar(value) {
	if (type(value) == 'object' && type(value.set) == 'array' && length(value.set) == 1)
		return value.set[0];
	return value;
}

function parse_ipv4_cidr(value) {
	let m = match(value, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
	if (!m) return null;
	let octets = [];
	for (let i = 1; i <= 4; i++) {
		if (length(m[i]) > 1 && match(m[i], /^0/)) return null;
		let n = int(m[i]);
		if (n > 255) return null;
		push(octets, n);
	}
	if (m[6] != null && length(m[6]) > 1 && match(m[6], /^0/)) return null;
	let plen = m[5] != null ? int(m[6]) : 32;
	if (plen < 0 || plen > 32) return null;
	return { octets: octets, plen: plen };
}

function ipv4_cidr_overlaps(a, b) {
	let f = parse_ipv4_cidr(a), t = parse_ipv4_cidr(b);
	if (f == null || t == null) return false;
	let bits = f.plen <= t.plen ? f.plen : t.plen, i = 0;
	while (bits > 0) {
		let take = bits >= 8 ? 8 : bits;
		let mask = (256 - (1 << (8 - take))) & 255;
		if ((f.octets[i] & mask) != (t.octets[i] & mask)) return false;
		i++;
		bits -= take;
	}
	return true;
}

function extra_rule_keys(rule, allowed) {
	for (let k in rule) if (index(allowed, k) == -1) return true;
	return false;
}

if (length(ARGV) != 10) fail('invalid arguments', 2);
let identity = match(ARGV[0], /^iifname "([a-zA-Z0-9_.:-]{1,15})" meta iif ([1-9][0-9]*)$/);
if (!identity) fail('invalid LAN identity', 2);
let mode = ARGV[1], v6 = ARGV[2], v6mode = ARGV[3], udp = ARGV[4], v6udp = ARGV[5];
let fakeip_range = ARGV[6], fakeip_range6 = ARGV[7], router_self_proxy = ARGV[8], enable_redirect_dns = ARGV[9];
if (!match(mode, /^(fake-ip|redir-host)(-tun|-mix)?$/) ||
	!match(v6, /^[01]$/) || !match(v6mode, /^[0-3]$/) ||
	!match(udp, /^[01]$/) || !match(v6udp, /^[01]$/) ||
	!match(router_self_proxy, /^[01]$/) || !match(enable_redirect_dns, /^[0-2]$/) ||
	!(fakeip_range == '0' || match(fakeip_range, /^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/[0-9]{1,2})?$/)) ||
	!(fakeip_range6 == '0' || fakeip_range6 == '' || match(fakeip_range6, /^[0-9a-fA-F:]+(\/[0-9]{1,3})?$/)))
	fail('unsupported policy configuration', 2);
let fake4 = null;
if (fakeip_range != '0') {
	fake4 = parse_ipv4_cidr(fakeip_range);
	if (fake4 == null) fail('unsupported policy configuration', 2);
}
let tun = match(mode, /-tun$/) != null, mixed = match(mode, /-mix$/) != null;
let mark4 = tun || mixed || udp == '1' || mode == 'fake-ip';
let mark6 = v6 == '1' && (v6udp == '1' || v6mode != '1');
let base_mode = match(mode, /^(fake-ip|redir-host)/)[1];
let fake6_enabled = fakeip_range6 != '' && fakeip_range6 != '0';
let need_tun = (mark4 && (tun || mixed)) || (mark6 && (v6mode == '2' || v6mode == '3'));
let PROXY_THROW_NETS = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16'];
let expected = {};
function need(target, chain, family, protocol) {
	expected[target] = { chain, family, protocol, lan: 0, lo: 0 };
}
if (!tun) need('openclash', 'dstnat', 'ipv4', 'tcp');
if (mark4) need('openclash_mangle', 'mangle_prerouting', 'ipv4', tun || mixed ? null : 'udp');
if (v6 == '1' && (v6mode == '1' || v6mode == '3')) need('openclash_v6', 'dstnat', 'ipv6', 'tcp');
if (mark6) need('openclash_mangle_v6', 'mangle_prerouting', 'ipv6', null);

let data;
try { data = json(stdin.read('all')); }
catch (error) { fail('malformed snapshot', 2); }
if (type(data?.fw4?.nftables) != 'array') fail('invalid fw4 JSON', 2);
for (let key in ['rule4', 'route4', 'rule6', 'route6'])
	if (type(data[key]) != 'array') fail(`invalid ${key} JSON`, 2);

function interfaces(links) {
	if (type(links) != 'array') fail('missing interface identity snapshot', 2);
	let names = {}, indices = {};
	for (let link in links) {
		if (type(link) != 'object' || type(link.ifname) != 'string' || !length(link.ifname) || length(link.ifname) > 15 ||
			type(link.ifindex) != 'int' || link.ifindex <= 0 ||
			link.ifname in names || `${link.ifindex}` in indices)
			fail('invalid/ambiguous interface identity snapshot', 2);
		names[link.ifname] = link.ifindex;
		indices[`${link.ifindex}`] = link.ifname;
	}
	return names;
}
let links = interfaces(data.links_before), after_links = interfaces(data.links_after);
if (length(keys(links)) != length(keys(after_links))) fail('interface identities changed during snapshot', 2);
for (let name, idx in links)
	if (after_links[name] != idx) fail('interface identities changed during snapshot', 2);
if (links[identity[1]] != int(identity[2])) fail('LAN identity differs from interface snapshot', 2);
if (need_tun && !('utun' in links)) fail('required utun interface missing', 2);

function vmap_openclash_target(node) {
	if (type(node) == 'array') {
		for (let el in node) {
			let t = vmap_openclash_target(el);
			if (t) return t;
		}
		return null;
	}
	if (type(node) == 'object') {
		if (node.jump?.target && match(node.jump.target, /^openclash(_v6|_mangle|_mangle_v6)?$/))
			return node.jump.target;
		if (node.goto?.target && match(node.goto.target, /^openclash(_v6|_mangle|_mangle_v6)?$/))
			return node.goto.target;
		for (let k in node) {
			let t = vmap_openclash_target(node[k]);
			if (t) return t;
		}
	}
	return null;
}

let chains = {}, backends = {};
for (let item in data.fw4.nftables) {
	let chain = item.chain;
	if (chain?.family == 'inet' && chain.table == 'fw4') chains[chain.name] = chain;
	let rule = item.rule;
	if (!rule || rule.family != 'inet' || rule.table != 'fw4') continue;
	if (type(rule.expr) != 'array') fail('invalid rule expressions', 2);
	backends[rule.chain] ??= [];
	push(backends[rule.chain], rule);
	if (rule.chain != 'dstnat' && rule.chain != 'mangle_prerouting') continue;
	for (let expr in rule.expr) {
		if (expr.map || expr.vmap) {
			let vtarget = vmap_openclash_target(expr.map || expr.vmap);
			if (vtarget) fail(`unsupported ${vtarget} vmap entry`, 1);
		}
	}
	let targets = filter(rule.expr, e => e.jump || e.goto);
	for (let verdict in targets) {
		let target = (verdict.jump || verdict.goto).target;
		if (!match(target, /^openclash(_v6|_mangle|_mangle_v6)?$/)) continue;
		let want = expected[target];
		if (!want || verdict.goto || want.chain != rule.chain) fail(`unexpected ${target} entry`, 1);
		let values = {};
		for (let expr in rule.expr) {
			if ('counter' in expr || expr.jump) continue;
			let m = expr.match;
			if (!m || m.op != '==') fail(`unsupported ${target} entry expression`, 1);
			let key = m.left?.meta?.key;
			if (m.left?.payload) key = `${m.left.payload.protocol}.${m.left.payload.field}`;
			if (!key || key in values) fail(`ambiguous ${target} match`, 1);
			values[key] = scalar(m.right);
			if (key == 'nfproto' && type(values[key]) == 'int')
				values[key] = values[key] == 2 ? 'ipv4' : values[key] == 10 ? 'ipv6' : values[key];
			if ((key == 'ip.protocol' || key == 'ip6.nexthdr' || key == 'l4proto') && type(values[key]) == 'int')
				values[key] = values[key] == 6 ? 'tcp' : values[key] == 17 ? 'udp' : values[key];
		}
		let proto = want.family == 'ipv4' ? 'ip.protocol' : 'ip6.nexthdr';
		let matched_proto = values[proto] != null ? values[proto] : (values.nfproto == want.family ? values.l4proto : null);
		// nft omits redundant nfproto when an ip/ip6 payload match implies it.
		// The protocol-specific key (not just the TCP/UDP value) binds the family.
		let implicit = want.protocol && values.nfproto == null && values[proto] == want.protocol;
		if ((!implicit && values.nfproto != want.family) || (want.protocol && matched_proto != want.protocol))
			fail(`wrong ${target} family/protocol`, 1);
		if (values[proto] != null && values.l4proto != null) fail(`ambiguous ${target} protocol match`, 1);
		let base = (want.protocol ? 2 : 1) - (implicit ? 1 : 0);
		let idx = number(values.iif);
		if ('iif' in values && type(values.iif) == 'string') {
			// nft 1.0.2 and target 1.1.6 print iif via the RTM_GETLINK cache
			// even with -n. Never equate iif and iifname without this mapping.
			if (values.iif in links) {
				if (idx != null) fail('ambiguous numeric interface name', 2);
				idx = links[values.iif];
			}
			else if (idx == null) fail('unresolved symbolic interface index', 2);
		}
		if (values.iifname == identity[1] && idx == int(identity[2]) &&
			length(keys(values)) == base + 2) want.lan++;
		else if (rule.chain == 'mangle_prerouting' && values.iifname == 'lo' &&
			number(values.mark) == 354 && length(keys(values)) == base + 2) want.lo++;
		else fail(`unscoped/stale ${target} ingress`, 1);
	}
}
for (let name, want in expected) {
	let base = chains[want.chain];
	if (!base || base.hook != 'prerouting' || base.type != (want.chain == 'dstnat' ? 'nat' : 'filter'))
		fail(`missing/wrong ${want.chain} hook`, 2);
	if (want.lan != 1 || want.lo != (want.chain == 'mangle_prerouting' ? 1 : 0))
		fail(`missing/duplicate ${name} entry`, 1);
	// Reject counter/RETURN-only remnants and dead code after an unconditional
	// terminal verdict (return/drop/accept with no match conditions).
	let functional = false;
	for (let rule in backends[name] || []) {
		let has_match = false, has_term = false, has_action = false;
		for (let expr in rule.expr) {
			if (expr.match) has_match = true;
			if (name == 'openclash' || name == 'openclash_v6') {
				if (expr.redirect) has_action = true;
			}
			else if (expr.tproxy || (expr.mangle?.key?.meta?.key == 'mark' && number(expr.mangle.value) == 354))
				has_action = true;
			if ('return' in expr || 'drop' in expr || 'accept' in expr) has_term = true;
		}
		if (has_action) { functional = true; break; }
		if (!has_match && has_term) break;
	}
	if (!chains[name] || !functional) fail(`missing functional ${name} backend`, 1);
}

function parse_ipv6_groups(value) {
	let v = lc(value);
	let halves = split(v, '::');
	if (length(halves) > 2) return null;
	let head = length(halves[0]) ? split(halves[0], ':') : [];
	let tail = [];
	if (length(halves) == 2) tail = length(halves[1]) ? split(halves[1], ':') : [];
	let groups = [];
	let i = 0;
	while (i < length(head)) { push(groups, head[i]); i++; }
	if (length(halves) == 2) {
		let zeros = 8 - length(head) - length(tail);
		if (zeros < 1) return null;
		i = 0;
		while (i < zeros) { push(groups, '0'); i++; }
		i = 0;
		while (i < length(tail)) { push(groups, tail[i]); i++; }
	}
	if (length(groups) != 8) return null;
	let nums = [];
	i = 0;
	while (i < 8) {
		if (!match(groups[i], /^[0-9a-f]{1,4}$/)) return null;
		push(nums, int(groups[i], 16));
		i++;
	}
	return nums;
}

function format_ipv6_groups(nums) {
	let best_start = -1, best_len = 0, cur_start = -1, cur_len = 0;
	let i = 0;
	while (i < 8) {
		if (nums[i] == 0) {
			if (cur_start < 0) { cur_start = i; cur_len = 1; } else cur_len++;
			if (cur_len > best_len) { best_len = cur_len; best_start = cur_start; }
		} else { cur_start = -1; cur_len = 0; }
		i++;
	}
	let out = [];
	if (best_len >= 2) {
		i = 0;
		while (i < best_start) { push(out, sprintf('%x', nums[i])); i++; }
		let right = [];
		i = best_start + best_len;
		while (i < 8) { push(right, sprintf('%x', nums[i])); i++; }
		return join(':', out) + '::' + join(':', right);
	}
	i = 0;
	while (i < 8) { push(out, sprintf('%x', nums[i])); i++; }
	return join(':', out);
}

function canonical_ipv6(value) {
	let nums = parse_ipv6_groups(value);
	if (nums == null) return null;
	return format_ipv6_groups(nums);
}

function canonical_ipv6_prefix(value, plen) {
	let nums = parse_ipv6_groups(value);
	if (nums == null || plen < 0 || plen > 128) return null;
	let bits = plen;
	let i = 0;
	while (i < 8) {
		if (bits >= 16) {
			bits -= 16;
		} else if (bits > 0) {
			let mask = (65536 - (1 << (16 - bits))) & 65535;
			nums[i] = nums[i] & mask;
			bits = 0;
		} else {
			nums[i] = 0;
		}
		i++;
	}
	return format_ipv6_groups(nums);
}

function preferred_priority(family, tunnel, rule) {
	let p = number(rule.priority);
	if (p == null) return false;
	if (tunnel) return p == 1888;
	return p > 0 && p < 32766;
}

function policy(family, needed, tunnel) {
	if (!needed) return;
	// TUN policy is restored by the synchronous reload helper. Missing or
	// duplicate fwmark rules are repairable there (status 1), as are <=2
	// non-TUN duplicates (revert_firewall runs two unprefixed ip rule dels);
	// truly ambiguous rules/routes are status 2 so fw-health does not loop reloads.
	let rules = filter(data[`rule${family}`], r => number(r.fwmark) == 354);
	let exact = filter(rules, r => number(r.table) == 354 &&
		(r.fwmask == null || number(r.fwmask) == 4294967295) &&
		(!r.src || r.src == 'all') && !r.dst && !r.iif && !r.oif && !('not' in r) &&
		!extra_rule_keys(r, ['priority', 'src', 'fwmark', 'fwmask', 'table']));
	// All modes: absent => repairable (1); malformed/ambiguous => not auto-repairable (2).
	let what_rule = tunnel ? 'TUN' : 'proxy';
	if (length(rules) == 0) fail(`missing IPv${family} ${what_rule} mark rule`, 1);
	if (length(exact) != length(rules)) fail(`ambiguous IPv${family} ${what_rule} mark rule`, 2);
	if (length(rules) != 1 && (tunnel || length(rules) > 2)) {
		if (tunnel) fail(`duplicate IPv${family} ${what_rule} mark rule`, 1);
		fail(`duplicate IPv${family} ${what_rule} mark rule`, 2);
	}
	let preferred = filter(rules, r => preferred_priority(family, tunnel, r));
	if (length(preferred) != length(rules)) fail(`IPv${family} ${what_rule} mark rule priority misplaced`, 1);
	if (length(rules) != 1) fail(`duplicate IPv${family} ${what_rule} mark rule (repairable <=2)`, 1);
	let defaults = filter(data[`route${family}`], r => number(r.table) == 354 && r.dst == 'default');
	let routes = filter(defaults, r =>
		r.dev == (tunnel ? 'utun' : 'lo') && (tunnel ? !r.type || r.type == 'unicast' : r.type == 'local') &&
		!r.gateway && !r.nexthops && index(r.flags || [], 'linkdown') == -1 &&
		index(r.flags || [], 'dead') == -1);
	if (tunnel) {
		if (length(defaults) == 0) fail(`missing IPv${family} proxy route`, 1);
		if (length(defaults) > 1) fail(`ambiguous IPv${family} proxy route`, 2);
		if (index(defaults[0].flags || [], 'linkdown') != -1) fail(`ambiguous IPv${family} proxy route (linkdown)`, 2);
		if (index(defaults[0].flags || [], 'dead') != -1) fail(`ambiguous IPv${family} proxy route (dead)`, 2);
		if (length(routes) != 1) {
			if (defaults[0].type && defaults[0].type != 'unicast') fail(`ambiguous IPv${family} proxy route`, 2);
			fail(`wrong IPv${family} TUN proxy route (single; repairable by replace)`, 1);
		}
	} else {
		if (length(defaults) == 0) fail(`missing IPv${family} proxy route`, 1);
		if (length(defaults) != 1 || length(routes) != 1) fail(`ambiguous IPv${family} proxy route`, 2);
	}
}
policy(4, mark4, tun || mixed);
policy(6, mark6, v6mode == '2' || v6mode == '3');

// IPv4 proxy helper restores PROXY_THROW_NETS in both TUN and non-TUN
// mark4 modes. Missing routes are repairable via reload manual; malformed
// throw routes are not (status 2). A raw0 fake-ip range means the prefix is
// unknown: require all throw entries rather than silently skipping them.
// Ranges that overlap the fake-ip prefix are skipped so fake-ip routing stays
// intact (longest-prefix throw would otherwise beat the table-354 default).
if (mark4) {
	let throws = filter(data.route4, r => number(r.table) == 354 && r.type == 'throw');
	let throw_ok = r => !r.gateway && !r.nexthops && index(r.flags || [], 'linkdown') == -1 &&
		index(r.flags || [], 'dead') == -1;
	for (let cidr in PROXY_THROW_NETS) {
		if (fake4 != null && ipv4_cidr_overlaps(fakeip_range, cidr)) continue;
		let matching = filter(throws, r => r.dst == cidr);
		if (length(matching) == 0) fail(`missing IPv4 proxy throw route ${cidr}`, 1);
		if (length(filter(matching, throw_ok)) != length(matching))
			fail(`ambiguous IPv4 proxy throw route ${cidr}`, 2);
	}
}

// IPv6 fake-ip bypass rule (pref 1887) is also restored by the helper.
if (v6 == '1' && (v6mode == '2' || v6mode == '3') && fake6_enabled &&
	(router_self_proxy == '1' || (enable_redirect_dns != '2' && base_mode == 'fake-ip'))) {
	let fm = match(fakeip_range6, /^([0-9a-fA-F:]+)(\/([0-9]{1,3}))?$/);
	if (!fm) fail('unsupported fake-ip6 range', 2);
	let plen = fm[3] != null ? int(fm[3]) : 128;
	let dst = canonical_ipv6_prefix(fm[1], plen);
	if (dst == null || plen < 0 || plen > 128) fail('unsupported fake-ip6 range', 2);
	let f6 = filter(data.rule6, r => number(r.priority) == 1887);
	if (length(f6) == 0) fail('missing IPv6 fake-ip6 rule', 1);
	let owned = filter(f6, r => number(r.table) == 354 && r.iif == 'lo' && (!r.src || r.src == 'all') &&
		!r.fwmark && !r.oif && !('not' in r) &&
		!extra_rule_keys(r, ['priority', 'src', 'dst', 'dstlen', 'iif', 'table']));
	if (length(owned) != length(f6)) fail('ambiguous IPv6 fake-ip6 rule', 2);
	if (length(owned) == 0) fail('missing IPv6 fake-ip6 rule', 1);
	let shaped = filter(owned, r => r.dst != null && canonical_ipv6(r.dst) != null &&
		(r.dstlen == null || (number(r.dstlen) == 128 || number(r.dstlen) > 0)));
	if (length(shaped) != length(owned)) fail('ambiguous IPv6 fake-ip6 rule', 2);
	let good = filter(shaped, r => {
		let rplen = r.dstlen == null ? 128 : number(r.dstlen);
		return rplen == plen && canonical_ipv6_prefix(r.dst, rplen) == dst;
	});
	if (length(good) == 0) fail('stale IPv6 fake-ip6 rule', 1);
	if (length(good) > 1) fail('duplicate IPv6 fake-ip6 rule', 1);
	if (length(good) != length(shaped)) fail('stale IPv6 fake-ip6 rule', 1);
}
print('PASS: owned LAN/marked-loopback ingress and required policy routes (not full proxy health)\n');
