#!/usr/bin/ruby
# SPDX-License-Identifier: GPL-2.0-only
# Never evaluate template input here. Only the final rendered YAML is accepted.
require 'yaml'
BASE = '/tmp/ax6-openclash'
UID = 51951
File.umask(0o077)
def refuse
  raise 'unsafe or unsupported OpenClash launch profile'
end

def secure_dir(path, uid, gid, perm)
  s = File.lstat(path)
  refuse unless s.directory? && s.uid == uid && s.gid == gid && s.mode & 0o7777 == perm
end

def guarded_source(path)
  s = File.lstat(path)
  refuse unless s.file? && s.uid.zero? && s.nlink == 1 && s.mode & 0o022 == 0
end

def strict(text)
  stream = YAML.parse_stream(text)
  refuse unless stream.children.size == 1
  pending = [[stream.children.first.root, 0]]
  count = 0
  until pending.empty?
    node, depth = pending.pop
    count += 1
    refuse if depth > 64 || count > 200_000 || !node || node.alias? || node.anchor
    if node.mapping?
      keys = {}
      node.children.each_slice(2) do |k, _|
        refuse unless k.scalar? && !keys.key?(k.value) && k.value != '<<'
        keys[k.value] = true
      end
    end
    (node.children || []).each { |v| pending << [v, depth+1] }
  end
  doc = YAML.safe_load(text, aliases: false)
  refuse unless doc.is_a?(Hash)
  doc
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
  refuse unless %w[config check].include?(slot)
  path = BASE + '/' + slot + '.yaml'
  # At most one unpublished inode per slot even after SIGKILL. Never truncate
  # a named file without verifying and locking that exact inode first.
  tmp = path + '.incoming'
  flags = File::RDWR | File::CREAT | File::NOFOLLOW | File::NONBLOCK
  File.open(tmp, flags, 0o600) do |f|
    refuse unless f.flock(File::LOCK_EX | File::LOCK_NB)
    s = f.stat
    p = File.lstat(tmp)
    refuse unless s.file? && s.uid == 0 && s.nlink == 1 &&
      s.dev == p.dev && s.ino == p.ino && [0, UID].include?(s.gid) &&
      (s.mode & 0o7777 == 0o600 || (s.gid == UID && s.mode & 0o7777 == 0o640))
    f.chmod(0o600)
    f.truncate(0)
    refuse unless f.write(text) == text.bytesize
    f.flush
    f.chown(0, UID)
    f.chmod(0o640)
    p = File.lstat(tmp)
    refuse unless p.nlink == 1 && s.dev == p.dev && s.ino == p.ino
    File.rename(tmp, path)
  end
end

def create_runtime(path)
  if File.exist?(path)
    # An existing cache belongs to the daemon. Never follow anything inside it.
    secure_dir(path, UID, UID, 0o700)
    return
  end
  Dir.mkdir(path, 0o700)
  %w[Country.mmdb GeoSite.dat GeoIP.dat ASN.mmdb].each do |name|
    src = '/etc/openclash/' + name
    next unless File.exist?(src)
    guarded_source(src)
    File.symlink(src, path + '/' + name)
  end
  File.chown(UID, UID, path)
  secure_dir(path, UID, UID, 0o700)
end

def normalize(doc, mode, controller)
  refuse unless doc.is_a?(Hash) && %w[proxy redirect].include?(mode)
  refuse unless controller.match?(/\A[1-9][0-9]{3,4}\z/) &&
    (1024..65535).cover?(controller.to_i) && !%w[7890 7892 7874].include?(controller)
  # Re-serialization prevents duplicate/top-level aliases. Reject ambiguous
  # case variants and keys capable of introducing other inbound listeners.
  doc.each_key { |k| refuse unless k.is_a?(String) && k == k.downcase && k.strip == k }
  %w[listeners tunnels tun ebpf tuic-server ntp external-controller-tls external-controller-unix
     external-controller-pipe external-controller-cors external-controller external-ui
     external-ui-url external-ui-name tls ss-config vmess-config shadowsocks
     port socks-port mixed-port redir-port tproxy-port routing-mark interface-name
     bind-address lan-allowed-ips lan-disallowed-ips].each { |k| doc.delete(k) }
  doc['allow-lan'] = true
  doc['bind-address'] = '*'
  doc[mode == 'proxy' ? 'port' : 'redir-port'] = mode == 'proxy' ? 7890 : 7892
  doc['external-controller'] = '127.0.0.1:' + controller
  # No remote subscription may set the local control secret. With no
  # provisioned secret, generate a private random one for this boot.
  pw = IO.popen(['/sbin/uci','-q','get','openclash.config.dashboard_password'], &:read).chomp
  if pw.empty?
    key = BASE + '/controller'
    unless File.exist?(key)
      File.open(key, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
        f.write(File.binread('/dev/urandom', 32).unpack1('H*'))
      end
    end
    guarded_source(key)
    refuse unless File.lstat(key).mode & 0o7777 == 0o600
    pw = File.read(key)
    refuse unless pw.match?(/\A[0-9a-f]{64}\z/)
  end
  refuse unless pw.bytesize.between?(1,256) && pw.match?(/\A[!-~]+\z/)
  doc['secret'] = pw
  doc['find-process-mode'] = 'off'
  doc['geo-auto-update'] = false
  doc['dns'] ||= {}
  dns = doc['dns']
  refuse unless dns.is_a?(Hash)
  dns.each_key { |k| refuse unless k.is_a?(String) && k == k.downcase && k.strip == k }
  dns['enable'] = true
  dns['listen'] = '127.0.0.1:7874'
  dns['enhanced-mode'] = 'redir-host'
  %w[rule-providers proxy-providers].each do |group|
    next if doc[group].nil?
    refuse unless doc[group].is_a?(Hash)
    dir = group == 'rule-providers' ? 'rule_provider' : 'proxy_provider'
    doc[group].each_value do |v|
      refuse unless v.is_a?(Hash) && !v.key?('age-secret-key')
      next if v['path'].nil?
      m = v['path'].to_s.match(%r{\A(?:\./|/etc/openclash/)?#{dir}/([^/]+)\z})
      refuse unless m && !%w[. ..].include?(m[1])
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
  refuse unless Process.uid.zero? && Process.euid.zero?
  action, source, mode, controller = ARGV
  refuse unless %w[input check subscription filter preflight run proxy-provider rule-provider].include?(action)
  if action == 'run'
    refuse unless source.match?(%r{\A/etc/openclash/[^/]+\.ya?ml\z}i)
  end
  guarded_source(source)
  refuse if File.size(source) > 4 * 1024 * 1024
  text = File.read(source)
  refuse if text.empty?
  doc = strict(text)
  exit 0 if action == 'input'
  if action == 'proxy-provider'
    proxies = doc.fetch('proxies')
    refuse unless proxies.is_a?(Array) && !proxies.empty? && proxies.all? { |e|
      e.is_a?(Hash) && e['name'].is_a?(String) && !e['name'].empty? && !e['skip-cert-verify']
    }
    exit 0
  elsif action == 'rule-provider'
    list = doc.fetch('payload')
    refuse unless list.is_a?(Array) && !list.empty? && list.all? { |v| v.is_a?(String) && !v.empty? }
    exit 0
  end
  if %w[filter subscription].include?(action)
    proxies = doc.fetch('proxies', [])
    providers = doc.fetch('proxy-providers', {})
    refuse unless proxies.is_a?(Array) && providers.is_a?(Hash)
    refuse unless proxies.all? { |p| p.is_a?(Hash) && p['name'].is_a?(String) && !p['name'].empty? } &&
      providers.all? { |k,v| k.is_a?(String) && !k.empty? && v.is_a?(Hash) && !v.key?('age-secret-key') }
    refuse if proxies.empty? && providers.empty?
    refuse if (proxies + providers.values).any? { |p| p['skip-cert-verify'] && p['skip-cert-verify'] != false }
    if action == 'filter'
      buf = STDIN.read(4097)
      refuse if !buf || buf.bytesize > 4096
      filters = buf.split(0.chr, -1)
      refuse unless filters.length == 2
      Regexp.timeout = 0.05
      keep, drop = filters.map { |s| s.empty? ? nil : Regexp.new(s, Regexp::IGNORECASE) }
      names = {}
      proxies.delete_if do |p|
        name = p['name']
        remove = (keep && !keep.match?(name)) || (drop && drop.match?(name))
        names[name] = true if remove
        remove
      end
      doc.fetch('proxy-groups', []).each do |g|
        g.fetch('proxies', []).delete_if { |n| names[n] }
      end
      providers.each_value do |provider|
        provider['filter'] = '(?i)' + filters[0] if keep
        provider['exclude-filter'] = '(?i)' + filters[1] if drop
      end
      refuse if proxies.empty? && providers.empty?
      output = YAML.dump(doc)
      refuse if output.bytesize > 4 * 1024 * 1024
      refuse unless File.binwrite(source, output) == output.bytesize
      exit 0
    end
  end
  prepare
  if action == 'run' || action == 'preflight'
    text = YAML.dump(normalize(doc, mode, controller))
    refuse if text.bytesize > 4 * 1024 * 1024
  end
  if action == 'run'
    create_runtime(BASE + '/runtime')
    write_config('config', text)
  else
    create_runtime(BASE + '/check')
    write_config('check', text)
  end
rescue StandardError
  warn 'AX6 OpenClash failed to prepare protected runtime'
  exit 1
end
