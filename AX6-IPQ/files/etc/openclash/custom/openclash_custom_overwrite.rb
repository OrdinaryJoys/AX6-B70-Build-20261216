require "yaml"
f = ARGV.fetch(0)
v = YAML.safe_load(File.read(f), aliases: true)
raise unless v.is_a?(Hash)
v["dns"] = {} if v["dns"].nil?
raise unless v["dns"].is_a?(Hash)
groups = v.fetch("proxy-groups", [])
raise unless groups.is_a?(Array) && groups.all? { |g| g.is_a?(Hash) }

# V25 + R16-E + Hotfix: DoT fix + fb fix + strip ALL skip-cert-verify URL params
# (#skip-cert-verify=true/1/t/yes/on & &skip-cert-verify=...) across DNS arrays
# and nameserver-policy so sanitized subscriptions pass ax6-stage.rb strict TLS check.
doh = {"tls://223.5.5.5#skip-cert-verify=true"=>"https://223.5.5.5/dns-query","tls://dot.pub#skip-cert-verify=true"=>"https://dns.alidns.com/dns-query","tls://dns.alidns.com#skip-cert-verify=true"=>"https://dns.alidns.com/dns-query","tls://dns.adguard.com:853"=>"https://dns.adguard.com/dns-query","tls://8.8.4.4:853"=>"https://dns.google/dns-query","tls://8.8.8.8:853"=>"https://dns.google/dns-query","tls://1.1.1.1:853"=>"https://cloudflare-dns.com/dns-query","tls://1.0.0.1:853"=>"https://cloudflare-dns.com/dns-query"}
strip_scv = lambda do |raw|
  mapped = doh[raw.to_s.strip] || raw.to_s
  mapped.gsub(/([?#&])skip-cert-verify=(?:true|1|t|yes|y|on|%74rue)(?:&|$)/i) { $1 == "&" ? "&" : ($&.end_with?("&") ? $1 : "") }.sub(/[?#&]\z/, "")
end
["nameserver","proxy-server-nameserver","fallback","default-nameserver"].each do |s|
  next unless v["dns"][s].is_a?(Array)
  v["dns"][s].map! { |e| strip_scv.call(e) }
end
if v["dns"]["nameserver-policy"].is_a?(Hash)
  v["dns"]["nameserver-policy"].transform_values! do |val|
    val.is_a?(Array) ? val.map { |e| strip_scv.call(e) } : strip_scv.call(val)
  end
end

v["profile"]||={}
v["profile"]["store-selected"]=true
groups.each{|g| g["type"]="select" if g["type"]=="fallback"}
ut=groups.select{|g|g["type"]=="url-test"}.map{|g|g["name"]}
groups.each{|p| next unless p["type"]=="select" && p["proxies"].is_a?(Array); mv=[]; ut.each{|n| mv<<n if p["proxies"].delete(n)}; p["proxies"].concat(mv) unless mv.empty?}

r=v["rules"]||[]
r.reject!{|x| x.to_s.match?(/uzhanw|liangzizy|baofeng|lfthirtytwo|huohua|haiju|ikanbot|gifshow|cacec\.com\.cn|lzcdn/)}
kw=["DOMAIN-KEYWORD,lzcdn,DIRECT","DOMAIN-KEYWORD,ikanbot,DIRECT","DOMAIN-KEYWORD,gifshow,DIRECT","DOMAIN-KEYWORD,haiju,DIRECT","DOMAIN-KEYWORD,huohua,DIRECT","DOMAIN-KEYWORD,baofeng,DIRECT","DOMAIN-SUFFIX,uzhanw.com,DIRECT","DOMAIN-SUFFIX,lfthirtytwo.com,DIRECT","DOMAIN-SUFFIX,liangzizy.com,DIRECT","DOMAIN-SUFFIX,cacec.com.cn,DIRECT"]
ipr=["IP-CIDR,45.205.0.0/16,DIRECT,no-resolve","IP-CIDR,37.77.0.0/16,DIRECT,no-resolve","IP-CIDR,74.113.0.0/16,DIRECT,no-resolve","IP-CIDR,23.224.0.0/16,DIRECT,no-resolve"]
(ipr+kw).reverse.each{|rule| r.unshift(rule) unless r.include?(rule)}
v["rules"]=r.uniq

# V26: subscription info nodes (server 127.0.0.1, port 1234) are display-only
# placeholders. A fresh clash cache selects the first group member, so strip
# them from every group or the default group dials a dead local port.
if v["proxies"].is_a?(Array)
  info_names = v["proxies"].select { |p| p["server"].to_s == "127.0.0.1" && p["port"].to_i == 1234 }.map { |p| p["name"] }
  groups.each do |g|
    next unless g["proxies"].is_a?(Array)
    g["proxies"].reject! { |pn| info_names.include?(pn) }
  end
end

# V27-V29: full-encryption DNS + Google-family anti-block.
# 1) plain CN nameservers -> DoH (encrypted resolution, no plaintext UDP);
# 2) nameserver-policy: googleapis.cn-family via Google DoH through the node,
#    avoiding the CN-IP trap where services.googleapis.cn resolves to CN IPs
#    that Google CN blocks for overseas clients (guide error table sec.14);
# 3) explicit Proxy rules for the same domains (DNS + rule dual path).
# V29: nameserver-policy previously pointed at Google DoH while
# respect-rules remained false, so the core dialled dns.google directly and
# timed out on the fixed line.  Force DNS upstream connections through rules;
# proxy-server-nameserver is already populated and breaks the node-DNS cycle.
# V30: subscription still contains plain https://doh.pub/dns-query entries;
# replace them everywhere in DNS arrays with reachable AliDNS DoH.
["nameserver","proxy-server-nameserver","fallback"].each do |s|
  next unless v["dns"][s].is_a?(Array)
  v["dns"][s].map! { |e| e.to_s.gsub("https://doh.pub/dns-query", "https://dns.alidns.com/dns-query") }
end

# Do not introduce a resolver loop if a subscription has no independent bootstrap.
if v["dns"]["proxy-server-nameserver"].is_a?(Array) && !v["dns"]["proxy-server-nameserver"].empty?
  v["dns"]["respect-rules"] = true
end
nsdoh = {"223.5.5.5"=>"https://223.5.5.5/dns-query", "119.29.29.29"=>"https://dns.alidns.com/dns-query"}
if v["dns"]["nameserver"].is_a?(Array)
  v["dns"]["nameserver"].map!{|e| nsdoh[e.to_s.strip] || e}
end
v["dns"]["nameserver-policy"] ||= {}
v["dns"]["nameserver-policy"].merge!({
  "+.services.googleapis.cn"=>"https://dns.google/dns-query",
  "+.googleapis.cn"=>"https://dns.google/dns-query",
  # V28: Google Play download CDN family also resolves through Google DoH.
  # The subscription defaults resolve these via CN DoH (aliyun/doh.pub),
  # whose answers for gvt1/gvt2 are empty on the fixed line (GFW DNS
  # filtering) -> the node exit cannot dial -> Play downloads fail while
  # the phone-on-cellular path (clean DNS) works. Verified symptom:
  # gvt1/gvt2 TLS fast-reset through every node while google.com is fine.
  "+.gvt1.com"=>"https://dns.google/dns-query",
  "+.gvt2.com"=>"https://dns.google/dns-query",
  "+.android.clients.google.com"=>"https://dns.google/dns-query",
  "+.googleapis.com"=>"https://dns.google/dns-query",
  "+.play.google.com"=>"https://dns.google/dns-query",
  "+.xn--ngstr-lra8j.com"=>"https://dns.google/dns-query"
})
grp = (groups.find{|g| g["type"]=="select"} || {})["name"]
if grp
  [
    "DOMAIN-SUFFIX,services.googleapis.cn",
    "DOMAIN-SUFFIX,googleapis.cn",
    "DOMAIN-SUFFIX,xn--ngstr-lra8j.com",
    # Override the subscription's later DIRECT rule.  Direct resolution and
    # dialing are blocked on the fixed line and generated repeated failures.
    "DOMAIN,safebrowsing.googleapis.com"
  ].reverse.each do |rr|
    rule = "#{rr},#{grp}"
    v["rules"].unshift(rule) unless v["rules"].include?(rule)
  end
end

# V31: OpenClash yml_change.sh unconditionally enables mihomo embedded NTP
# and defaults it to time.apple.com, which times out on this line and emits
# repeated "Sync time failed" warnings. The router's system ntpd is healthy
# (ntp.tencent.com/ntp.aliyun.com/ntp.ntsc.ac.cn), so disable the redundant
# inner clock sync and let mihomo use the system clock.
v["ntp"] = {} unless v["ntp"].is_a?(Hash)
v["ntp"]["enable"] = false

File.open(f,"w",0o600){|x| YAML.dump(v,x)}
