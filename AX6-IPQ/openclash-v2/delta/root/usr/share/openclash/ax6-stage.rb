#!/usr/bin/ruby
# SPDX-License-Identifier: GPL-2.0-only
# Never evaluate template input here. Only the final rendered YAML is accepted.
# R15 hardened (RT-RB-01..04): recursive TLS verification check on ALL actions,
# mandatory normalization before writing check.yaml/config.yaml, SSRF guard on
# http providers, atomic filter writes, and runtime symlink re-verification.
require 'yaml'
require 'uri'
require 'ipaddr'

BASE = '/tmp/ax6-openclash'
UID = 51951
File.umask(0o077)

def refuse(reason = 'unsafe or unsupported OpenClash launch profile')
  raise reason
end

def secure_dir(path, uid, gid, perm)
  s = File.lstat(path)
  refuse("unsafe dir #{path}") unless s.directory? && s.uid == uid && s.gid == gid && s.mode & 0o7777 == perm
end

def guarded_source(path)
  s = File.lstat(path)
  refuse("unsafe source #{path}") unless s.file? && s.uid.zero? && s.nlink == 1 && s.mode & 0o022 == 0
end

def strict(text)
  stream = YAML.parse_stream(text)
  refuse('multi-doc yaml') unless stream.children.size == 1
  pending = [[stream.children.first.root, 0]]
  count = 0
  until pending.empty?
    node, depth = pending.pop
    count += 1
    refuse('yaml complexity or alias') if depth > 64 || count > 200_000 || !node || node.alias? || node.anchor
    if node.mapping?
      keys = {}
      node.children.each_slice(2) do |k, _|
        refuse('duplicate or merge key') unless k.scalar? && !keys.key?(k.value) && k.value != '<<'
        keys[k.value] = true
      end
    end
    (node.children || []).each { |v| pending << [v, depth + 1] }
  end
  doc = YAML.safe_load(text, aliases: false)
  refuse('non-mapping yaml root') unless doc.is_a?(Hash)
  doc
end

# RT-RB-03: recursively forbid skip-cert-verify / tls.insecure everywhere
# (including proxy-providers.<name>.override.skip-cert-verify and nested maps).
def check_tls_safe(node)
  stack = [node]
  while (cur = stack.pop)
    if cur.is_a?(Hash)
      cur.each do |k, v|
        kl = k.to_s.downcase.strip
        refuse('skip-cert-verify forbidden') if kl == 'skip-cert-verify' && v && v != false && v.to_s.downcase != 'false'
        if kl == 'tls' && v.is_a?(Hash)
          v.each do |tk, tv|
            if tk.to_s.downcase.strip == 'insecure' && tv && tv != false && tv.to_s.downcase != 'false'
              refuse('tls.insecure forbidden')
            end
          end
        end
        refuse('age-secret-key forbidden') if kl == 'age-secret-key'
        stack << v if v.is_a?(Hash) || v.is_a?(Array)
      end
    elsif cur.is_a?(Array)
      cur.each { |el| stack << el if el.is_a?(Hash) || el.is_a?(Array) }
    end
  end
end

# RT-RB-02: reject SSRF provider URLs targeting loopback, link-local, RFC1918, ULA, or non-https.
PRIVATE_RANGES = %w[
  0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
  172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 ::/128 ::1/128 fc00::/7 fe80::/10
].map { |cidr| IPAddr.new(cidr) }

def check_provider_url(url)
  refuse('invalid provider url') unless url.is_a?(String) && !url.empty? && url.bytesize <= 2048
  uri = URI.parse(url)
  refuse('provider url must be https') unless uri.scheme == 'https' && uri.host && !uri.host.empty?
  host = uri.host.downcase.sub(/\A\[(.*)\]\z/, '\1')
  refuse('provider host loopback') if host == 'localhost' || host.end_with?('.localhost', '.local')
  begin
    ip = IPAddr.new(host)
    refuse('provider ip private') if PRIVATE_RANGES.any? { |r| r.include?(ip) }
  rescue IPAddr::InvalidAddressError
    # Hostname (non-literal IP) permitted over https
  end
rescue URI::InvalidURIError
  refuse('malformed provider url')
end

def prepare
  secure_dir('/tmp', 0, 0, 0o1777)
  unless File.exist?(BASE)
    Dir.mkdir(BASE, 0o700)
    File.chown(0, UID, BASE)
    File.chmod(0o750, BASE)
  end
  secure_dir(BASE, 0, UID, 0o750)
end

def write_config(slot, text)
  refuse('invalid slot') unless %w[config check].include?(slot)
  path = BASE + '/' + slot + '.yaml'
  # At most one unpublished inode per slot even after SIGKILL. Never truncate
  # a named file without verifying and locking that exact inode first.
  tmp = path + '.incoming'
  flags = File::RDWR | File::CREAT | File::NOFOLLOW | File::NONBLOCK
  File.open(tmp, flags, 0o600) do |f|
    refuse('slot lock busy') unless f.flock(File::LOCK_EX | File::LOCK_NB)
    s = f.stat
    p = File.lstat(tmp)
    refuse('unsafe staging inode') unless s.file? && s.uid == 0 && s.nlink == 1 &&
      s.dev == p.dev && s.ino == p.ino && [0, UID].include?(s.gid) &&
      (s.mode & 0o7777 == 0o600 || (s.gid == UID && s.mode & 0o7777 == 0o640))
    f.chmod(0o600)
    f.truncate(0)
    refuse('short staging write') unless f.write(text) == text.bytesize
    f.flush
    f.chown(0, UID)
    f.chmod(0o640)
    p = File.lstat(tmp)
    refuse('staging inode moved') unless p.nlink == 1 && s.dev == p.dev && s.ino == p.ino
    File.rename(tmp, path)
  end
end

def write_atomic_root(path, text)
  tmp = path + '.ax6tmp'
  flags = File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW
  File.unlink(tmp) if File.exist?(tmp) || File.symlink?(tmp)
  File.open(tmp, flags, 0o600) do |f|
    refuse('short atomic write') unless f.write(text) == text.bytesize
    f.flush
    f.fsync
  end
  File.rename(tmp, path)
ensure
  File.unlink(tmp) if defined?(tmp) && (File.exist?(tmp) || File.symlink?(tmp))
end

GEO_FILES = %w[Country.mmdb GeoSite.dat GeoIP.dat ASN.mmdb].freeze

def create_runtime(path)
  secure_dir('/etc/openclash', 0, 0, 0o755) if File.exist?('/etc/openclash')
  if File.exist?(path)
    # RT-RB-02: re-verify directory ownership AND ensure no tampered symlinks
    # inside UID-owned runtime/check dirs point outside /etc/openclash/<geo>.
    secure_dir(path, UID, UID, 0o700)
    Dir.children(path).each do |entry|
      child = path + '/' + entry
      st = File.lstat(child)
      next unless st.symlink?
      target = File.readlink(child)
      refuse("unsafe runtime symlink #{entry}") unless GEO_FILES.include?(entry) && target == '/etc/openclash/' + entry
    end
    return
  end
  Dir.mkdir(path, 0o700)
  GEO_FILES.each do |name|
    src = '/etc/openclash/' + name
    next unless File.exist?(src)
    guarded_source(src)
    File.symlink(src, path + '/' + name)
  end
  File.chown(UID, UID, path)
  secure_dir(path, UID, UID, 0o700)
end

def normalize(doc, mode, controller)
  refuse('invalid mode') unless doc.is_a?(Hash) && %w[proxy redirect].include?(mode)
  refuse('invalid controller port') unless controller.match?(/\A[1-9][0-9]{3,4}\z/) &&
    (1024..65535).cover?(controller.to_i) && !%w[7890 7892 7874].include?(controller)
  # Re-serialization prevents duplicate/top-level aliases. Reject ambiguous
  # case variants and keys capable of introducing other inbound listeners.
  doc.each_key { |k| refuse('non-canonical top key') unless k.is_a?(String) && k == k.downcase && k.strip == k }
  check_tls_safe(doc)
  %w[listeners tunnels tun ebpf tuic-server ntp external-controller-tls external-controller-unix
     external-controller-pipe external-controller-cors external-controller external-ui
     external-ui-url external-ui-name tls ss-config vmess-config shadowsocks
     port socks-port mixed-port redir-port tproxy-port routing-mark interface-name
     bind-address lan-allowed-ips lan-disallowed-ips
     geox-url hosts sniffer script profile].each { |k| doc.delete(k) }
  doc['allow-lan'] = true
  doc['bind-address'] = '*'
  doc[mode == 'proxy' ? 'port' : 'redir-port'] = mode == 'proxy' ? 7890 : 7892
  doc['external-controller'] = '127.0.0.1:' + controller
  # No remote subscription may set the local control secret. With no
  # provisioned secret, generate a private random one for this boot.
  pw = File.executable?('/sbin/uci') ? IO.popen(['/sbin/uci', '-q', 'get', 'openclash.config.dashboard_password'], &:read).chomp : ''
  if pw.empty?
    key = BASE + '/controller'
    unless File.exist?(key)
      File.open(key, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
        f.write(File.binread('/dev/urandom', 32).unpack1('H*'))
      end
    end
    guarded_source(key)
    refuse('unsafe controller key mode') unless File.lstat(key).mode & 0o7777 == 0o600
    pw = File.read(key)
    refuse('malformed controller key') unless pw.match?(/\A[0-9a-f]{64}\z/)
  end
  refuse('invalid controller secret') unless pw.bytesize.between?(1, 256) && pw.match?(/\A[!-~]+\z/)
  doc['secret'] = pw
  doc['find-process-mode'] = 'off'
  doc['geo-auto-update'] = false
  doc['dns'] ||= {}
  dns = doc['dns']
  refuse('invalid dns section') unless dns.is_a?(Hash)
  dns.each_key { |k| refuse('non-canonical dns key') unless k.is_a?(String) && k == k.downcase && k.strip == k }
  dns['enable'] = true
  dns['listen'] = '127.0.0.1:7874'
  dns['enhanced-mode'] = 'redir-host'
  %w[rule-providers proxy-providers].each do |group|
    next if doc[group].nil?
    refuse("invalid #{group}") unless doc[group].is_a?(Hash)
    dir = group == 'rule-providers' ? 'rule_provider' : 'proxy_provider'
    doc[group].each_value do |v|
      refuse("invalid #{group} entry") unless v.is_a?(Hash) && !v.key?('age-secret-key')
      check_provider_url(v['url']) if v['type'] == 'http' || v.key?('url')
      next if v['path'].nil?
      m = v['path'].to_s.match(%r{\A(?:\./|/etc/openclash/)?#{dir}/([^/]+)\z})
      refuse('unsafe provider path') unless m && !%w[. ..].include?(m[1])
      if v['type'] == 'file'
        src = '/etc/openclash/' + dir + '/' + m[1]
        secure_dir('/etc/openclash/' + dir, 0, 0, 0o755)
        guarded_source(src)
        v['path'] = src
      else
        v['path'] = './' + dir + '/' + m[1]
      end
    end
  end
  doc
end

begin
  refuse('root required') unless Process.uid.zero? && Process.euid.zero?
  action, source, mode, controller = ARGV
  refuse('invalid action') unless %w[input check subscription filter preflight run proxy-provider rule-provider].include?(action)
  if action == 'run'
    refuse('invalid run source') unless source.match?(%r{\A/etc/openclash/[^/]+\.ya?ml\z}i)
  end
  guarded_source(source)
  refuse('source exceeds 4 MiB') if File.size(source) > 4 * 1024 * 1024
  text = File.read(source)
  refuse('empty source') if text.empty?
  doc = strict(text)
  check_tls_safe(doc)
  exit 0 if action == 'input'
  if action == 'proxy-provider'
    proxies = doc.fetch('proxies')
    refuse('invalid proxy-provider') unless proxies.is_a?(Array) && !proxies.empty? && proxies.all? { |e|
      e.is_a?(Hash) && e['name'].is_a?(String) && !e['name'].empty?
    }
    exit 0
  elsif action == 'rule-provider'
    list = doc.fetch('payload')
    refuse('invalid rule-provider') unless list.is_a?(Array) && !list.empty? && list.all? { |v| v.is_a?(String) && !v.empty? }
    exit 0
  end
  if %w[filter subscription].include?(action)
    proxies = doc.fetch('proxies', [])
    providers = doc.fetch('proxy-providers', {})
    refuse('invalid proxies/providers') unless proxies.is_a?(Array) && providers.is_a?(Hash)
    refuse('malformed proxy or provider') unless proxies.all? { |p| p.is_a?(Hash) && p['name'].is_a?(String) && !p['name'].empty? } &&
      providers.all? { |k, v| k.is_a?(String) && !k.empty? && v.is_a?(Hash) && !v.key?('age-secret-key') }
    refuse('no proxies or providers') if proxies.empty? && providers.empty?
    if action == 'filter'
      buf = STDIN.read(4097)
      refuse('filter stdin overflow') if !buf || buf.bytesize > 4096
      filters = buf.split(0.chr, -1)
      refuse('filter format') unless filters.length == 2
      Regexp.timeout = 0.05
      keep, drop = filters.map { |s| s.empty? ? nil : Regexp.new(s, Regexp::IGNORECASE) }
      names = {}
      proxies.delete_if do |p|
        name = p['name']
        remove = (keep && !keep.match?(name)) || (drop && drop.match?(name))
        names[name] = true if remove
        remove
      end
      groups = doc.fetch('proxy-groups', [])
      if groups.is_a?(Array)
        groups.each do |g|
          next unless g.is_a?(Hash) && g['proxies'].is_a?(Array)
          g['proxies'].delete_if { |n| names[n] }
          g['proxies'] << 'DIRECT' if g['proxies'].empty? && !g.key?('use')
        end
      end
      providers.each_value do |provider|
        provider['filter'] = '(?i)' + filters[0] if keep
        provider['exclude-filter'] = '(?i)' + filters[1] if drop
      end
      refuse('all proxies filtered out') if proxies.empty? && providers.empty?
      output = YAML.dump(doc)
      refuse('filtered yaml exceeds 4 MiB') if output.bytesize > 4 * 1024 * 1024
      write_atomic_root(source, output)
      exit 0
    end
  end
  prepare
  # RT-RB-04: ALWAYS normalize before writing check.yaml OR config.yaml so
  # raw untrusted subscription YAML never reaches clash_meta -t!
  eff_mode = (mode && !mode.empty?) ? mode : 'proxy'
  eff_ctrl = (controller && !controller.empty?) ? controller : '9090'
  text = YAML.dump(normalize(doc, eff_mode, eff_ctrl))
  refuse('normalized yaml exceeds 4 MiB') if text.bytesize > 4 * 1024 * 1024
  if action == 'run'
    create_runtime(BASE + '/runtime')
    write_config('config', text)
  else
    create_runtime(BASE + '/check')
    write_config('check', text)
  end
rescue StandardError => e
  warn "AX6 OpenClash failed to prepare protected runtime: #{e.message}"
  exit 1
end
