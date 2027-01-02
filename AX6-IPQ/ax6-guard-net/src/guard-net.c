// SPDX-License-Identifier: GPL-2.0-only
// Pure, bounded policy compiler. No paths, commands, sockets or persistent state.
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEV 128
#define MAX_PORT 32
#define MAX_DOC 24576
#define MAX_PEERS 32
#define MAX_EGRESS 64
#define N(a) (sizeof(a)/sizeof((a)[0]))

enum role { ADMIN, WORK, IOT, GUEST, REMOTE, SERVICE, PENDING, ROLES };
static const char *const roles[] = {
    "admin", "work", "iot", "guest", "remote", "service", "pending"
};
struct device {
    char *id, *iface, *mac, *addr[2];
    unsigned role;
    bool active;
};
struct egress_ep {
    const char *ip;
    unsigned k, target, proto, port; /* target: 0=dns 1=proxy; proto: 0=tcp 1=udp */
};
static struct {
    char doc[MAX_DOC+2], *wan, *cloud[2], *port[MAX_PORT];
    uint32_t version;
    bool dns, direct, proxy, redirect;
    struct device dev[MAX_DEV];
    struct { const char *local, *peer; unsigned k; } zt[MAX_PEERS];
    struct egress_ep eg[MAX_EGRESS];
    unsigned peers, egresses;
    size_t devices, ports;
    unsigned live[ROLES], counts[ROLES];
} p;

static bool equal(const char *a, const char *b) { return !strcmp(a, b); }
static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool lower(char c) { return c >= 'a' && c <= 'z'; }
static bool name(const char *s, size_t max)
{
    if (!lower(*s) || strlen(s)>max || equal(s,"lo")) return false;
    for (; *s; s++)
        if (!lower(*s) && !digit(*s) && *s!='_' && *s!='-') return false;
    return true;
}
static bool iface_name(const char *s, size_t max)
{
    size_t len = strlen(s);
    if (!len || !lower(*s) || len>max || equal(s,"lo") || s[len-1]=='.') return false;
    bool prev_dot = false;
    for (size_t i=0; i<len; i++) {
        char c = s[i];
        if (c=='.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else {
            if (!lower(c) && !digit(c) && c!='_' && c!='-') return false;
            prev_dot = false;
        }
    }
    return true;
}
static bool unicast_mac(const char *s)
{
    if (strlen(s)!=17 || equal(s,"00:00:00:00:00:00")) return false;
    for (unsigned j=0; j<17; j++) {
        if (j%3==2) {
            if (s[j]!=':') return false;
        } else if (!digit(s[j]) && (s[j]<'a' || s[j]>'f')) return false;
    }
    return strchr("02468ace",s[1])!=NULL;
}
static bool address(const char *s, unsigned k)
{
    unsigned char b[16]={0};
    char canon[INET6_ADDRSTRLEN];
    int af=k ? AF_INET6 : AF_INET;
    if (inet_pton(af,s,b)!=1 || !inet_ntop(af,b,canon,sizeof(canon)) ||
        !equal(s,canon)) return false;
    if (k) return (b[0]&0xe0)==0x20 || (b[0]&0xfe)==0xfc;
    return b[0]!=0 && b[0]!=127 && b[0]<224 && !(b[0]==169 && b[1]==254);
}
static bool header(char **a)
{
    if (!equal(a[0],"AX6NET1") || !iface_name(a[4],15) ||
        !address(a[5],0) || !address(a[6],1)) return false;
    if (a[1][0]=='0' || strlen(a[1])>9) return false;
    for (char *t=a[1]; *t; t++) {
        if (!digit(*t)) return false;
        p.version=p.version*10+(uint32_t)(*t-'0');
    }
    if (!p.version) return false;
    p.dns=equal(a[2],"up");
    p.direct=equal(a[3],"direct");
    p.redirect=equal(a[3],"redirect");
    p.proxy=equal(a[3],"proxy") || p.redirect;
    if ((!p.dns && !equal(a[2],"hold")) ||
        (!p.direct && !p.proxy && !equal(a[3],"hold"))) return false;
    p.wan=a[4]; p.cloud[0]=a[5]; p.cloud[1]=a[6];
    return true;
}
static bool append_device(char **a)
{
    if (p.devices==MAX_DEV || p.ports || p.peers || p.egresses || !name(a[1],24) || !iface_name(a[4],15) ||
        equal(a[4],p.wan) || !unicast_mac(a[5])) return false;
    unsigned role=0;
    while (role<ROLES && !equal(a[2],roles[role])) role++;
    bool active=equal(a[3],"active");
    if (role==ROLES || (!active && !equal(a[3],"revoked")) ||
        (role==PENDING && active)) return false;
    for (unsigned k=0; k<2; k++)
        if (!address(a[6+k],k) || equal(a[6+k],p.cloud[k])) return false;
    for (unsigned i=0; i<p.devices; i++) {
        const struct device *d=&p.dev[i];
        if (equal(a[1],d->id) || equal(a[5],d->mac) ||
            equal(a[6],d->addr[0]) || equal(a[7],d->addr[1]) ||
            (equal(a[4],d->iface) && role!=d->role)) return false;
    }
    p.counts[role]++;
    if (active) p.live[role]++;
    p.dev[p.devices++]=(struct device){a[1],a[4],a[5],{a[6],a[7]},role,active};
    return true;
}
static bool append_port(char *s)
{
    if (p.peers || p.egresses || p.ports==MAX_PORT || !iface_name(s,15) || equal(s,p.wan)) return false;
    for (unsigned i=0;i<p.devices;i++) if (equal(s,p.dev[i].iface)) return false;
    for (unsigned i=0;i<p.ports;i++) if (equal(s,p.port[i])) return false;
    p.port[p.ports++]=s;
    return true;
}
// Optional final records for a managed private transport. Bind both
// endpoints to the plan's WAN. No peer discovery, public internet,
// dynamic port, port mapping, redirection or overlay service entitlement.
static bool private_ip(const char *a, unsigned k)
{
    unsigned char b[16];
    if (!address(a,k) || inet_pton(k ? AF_INET6 : AF_INET,a,b)!=1)
        return false;
    if (k) return (b[0]&0xfe)==0xfc;
    if (b[0]==10)
        return (b[1] || b[2] || b[3]) && !(b[1]==255 && b[2]==255 && b[3]==255);
    if (b[0]==172 && b[1]>=16 && b[1]<=31)
        return (b[1]!=16 || b[2] || b[3]) && !(b[1]==31 && b[2]==255 && b[3]==255);
    if (b[0]==192 && b[1]==168)
        return (b[2] || b[3]) && !(b[2]==255 && b[3]==255);
    return false;
}
static bool append_peer(char **a)
{
    unsigned k=equal(a[1],"6"), n=p.peers;
    if (p.egresses || (!k && !equal(a[1],"4")) || !p.proxy || !p.counts[REMOTE] ||
        n==MAX_PEERS || !private_ip(a[2],k) || !private_ip(a[3],k) ||
        equal(a[2],a[3]) || equal(p.cloud[k],a[2]) || equal(p.cloud[k],a[3]))
        return false;
    for (size_t i=0;i<p.devices;i++)
        if (equal(p.dev[i].addr[k],a[2]) || equal(p.dev[i].addr[k],a[3]))
            return false;
    if (n && (p.zt[n-1].k>k || (p.zt[n-1].k==k &&
        (!equal(p.zt[n-1].local,a[2]) || strcmp(p.zt[n-1].peer,a[3])>=0))))
        return false;
    p.zt[n].k=k;
    p.zt[n].local=a[2];
    p.zt[n].peer=a[3];
    p.peers++;
    return true;
}
/* Optional multi-endpoint egress records (R16-E):
 *   E <4|6> <proxy|dns> <tcp|udp> <canonical-ip> <port>
 * Eliminates the single-cloud-IP :443/:853 bottleneck while preserving strict
 * per-UID, per-protocol, per-port allowlisting on WAN. */
static bool parse_port(const char *s, unsigned *out)
{
    if (!s || !*s || s[0]=='0' || strlen(s)>5) return false;
    unsigned v=0;
    for (; *s; s++) {
        if (!digit(*s)) return false;
        v=v*10+(unsigned)(*s-'0');
    }
    if (v<1 || v>65535) return false;
    *out=v;
    return true;
}
static bool append_egress(char **a)
{
    unsigned k=equal(a[1],"6"), target=equal(a[2],"proxy"), proto=equal(a[3],"udp"), port=0;
    if ((!k && !equal(a[1],"4")) || (!target && !equal(a[2],"dns")) ||
        (!proto && !equal(a[3],"tcp")) || p.egresses==MAX_EGRESS ||
        !address(a[4],k) || !parse_port(a[5],&port))
        return false;
    /* P2-3: reject duplicates of primary cloud[k]:443 (proxy) or :853 (dns). */
    if (!proto && equal(a[4], p.cloud[k]) &&
        ((target && port == 443) || (!target && port == 853)))
        return false;
    for (unsigned i=0;i<p.egresses;i++) {
        const struct egress_ep *e=&p.eg[i];
        if (e->k==k && e->target==target && e->proto==proto &&
            e->port==port && equal(e->ip,a[4]))
            return false;
    }
    p.eg[p.egresses++]=(struct egress_ep){a[4],k,target,proto,port};
    return true;
}
static bool parse(void)
{
    size_t n=fread(p.doc,1,MAX_DOC+1,stdin);
    if (ferror(stdin) || !n || n>MAX_DOC || p.doc[n-1]!='\n') return false;
    for (size_t j=0;j<n;j++) {
        unsigned char c=p.doc[j];
        if (c!='\n' && (c<32 || c>126)) return false;
    }
    char *line=p.doc;
    unsigned rows=0;
    while (*line) {
        char *end=strchr(line,'\n');
        if (!end || end==line || end-line>180) return false;
        *end=0;
        char *a[8], *q=line;
        unsigned words=0;
        for (;;) {
            if (words==N(a) || !*q || *q==' ') return false;
            a[words++]=q;
            q=strchr(q,' ');
            if (!q) break;
            *q++=0;
        }
        if (!rows) {
            if (words!=7 || !header(a)) return false;
        } else if (words==8 && equal(a[0],"D")) {
            if (!append_device(a)) return false;
        } else if (words==2 && equal(a[0],"B")) {
            if (!append_port(a[1])) return false;
        } else if (words==4 && equal(a[0],"Z")) {
            if (!append_peer(a)) return false;
        } else if (words==6 && equal(a[0],"E")) {
            if (!append_egress(a)) return false;
        } else return false;
        rows++;
        line=end+1;
    }
    return p.live[ADMIN]>=1;
}

// Only canonical numeric addresses and names in the restricted alphabet reach nft.
// No caller-supplied expressions. Source and return paths both use the current set.
static const char *family(unsigned k) { return k?"ip6":"ip"; }
static unsigned bits(unsigned k) { return k?6:4; }

static void sets(unsigned r, unsigned k)
{
    for (unsigned dst=0;dst<2;dst++) {
        printf(" set %c%u_%s { type ifname . %sipv%u_addr; elements = { ",
            dst?'d':'s',bits(k),roles[r],dst?"":"ether_addr . ",bits(k));
        bool first=true;
        for (unsigned i=0;i<p.devices;i++) {
            const struct device *d=&p.dev[i];
            if (d->role!=r || !d->active) continue;
            printf("%s\"%s\" . ",first?"":", ",d->iface);
            if (!dst) printf("%s . ",d->mac);
            printf("%s",d->addr[k]);
            first=false;
        }
        puts(" }; }");
    }
}
static void src(unsigned r,unsigned k)
{
    printf("  iifname . ether saddr . %s saddr @s%u_%s ",family(k),bits(k),roles[r]);
}
static void dst(unsigned r,unsigned k)
{
    printf("  oifname . %s daddr @d%u_%s ",family(k),bits(k),roles[r]);
}
// Reuse one exact protocol/port set across both families and both
// directions. Every member remains subject to its role-specific tuple.
static void ports(void)
{
    printf(" set admin_ports { type inet_proto . inet_service; flags constant; elements = { tcp . 22, tcp . 80, tcp . 443, tcp . 9876%s }; }\n",
           p.dns?", tcp . 53, udp . 53":"");
    if (!p.dns) return;
    if (p.live[IOT] || p.live[GUEST] || (p.live[WORK] && (!p.proxy || p.redirect)))
        puts(" set dns_ports { type inet_proto . inet_service; flags constant; elements = { tcp . 53, udp . 53 }; }");
    if (p.proxy && !p.redirect && p.live[WORK])
        puts(" set work_ports { type inet_proto . inet_service; flags constant; elements = { tcp . 53, udp . 53, tcp . 7890 }; }");
}

static void local_rules(unsigned k,bool response)
{
    for (unsigned r=ADMIN;r<=GUEST;r++) {
        if (!p.live[r] || (!p.dns && r!=ADMIN)) continue;
        const char *match = r==ADMIN?"admin":
            (r==WORK && p.proxy && !p.redirect?"work":"dns");
        if (!response) {
            printf("  meta l4proto . th dport @%s_ports ct direction original ", match);
            src(r,k);
        } else {
            printf("  meta l4proto . th sport @%s_ports ct direction reply ct state established ", match);
            dst(r,k);
        }
        puts("accept");
    }
    // Explicit relay profile: neither a local root process nor an arbitrary
    // forwarded peer inherits the DNS / egress identity. Dedicated test UIDs.
    if (p.dns && (p.direct || p.proxy)) {
        for (unsigned i=0;i<(p.proxy && p.live[WORK]?2u:1u);i++) {
            if (response)
                printf("  oifname \"%s\" %s daddr %s meta skuid %u ct direction original tcp dport %u accept\n",
                       p.wan,family(k),p.cloud[k],i?51951:51952,i?443:853);
            else
                printf("  iifname \"%s\" %s saddr %s ct direction reply ct state established tcp sport %u accept\n",
                       p.wan,family(k),p.cloud[k],i?443:853);
        }
        for (unsigned i=0;i<p.egresses;i++) {
            const struct egress_ep *e=&p.eg[i];
            if (e->k!=k) continue;
            if (e->target && !(p.proxy && p.live[WORK])) continue;
            const char *l4=e->proto?"udp":"tcp";
            unsigned uid=e->target?51951u:51952u;
            if (response)
                printf("  oifname \"%s\" %s daddr %s meta skuid %u ct direction original %s dport %u accept\n",
                       p.wan,family(k),e->ip,uid,l4,e->port);
            else
                printf("  iifname \"%s\" %s saddr %s ct direction reply ct state established %s sport %u accept\n",
                       p.wan,family(k),e->ip,l4,e->port);
        }
    }
}
static void cross(unsigned r,unsigned k,const char *proto,unsigned port,bool internal)
{
    if (!p.live[r] || (internal && !p.live[SERVICE])) return;
    // Reject unrelated ports and directions before tuple lookups.
    printf("  %s dport %u ct direction original ",proto,port);
    src(r,k);
    if (internal) dst(SERVICE,k);
    else {
        printf("oifname \"%s\" ",p.wan);
        if (r==IOT) printf("%s daddr %s ",family(k),p.cloud[k]);
    }
    puts("accept");
    printf("  %s sport %u ct direction reply ct state established ",proto,port);
    if (internal) src(SERVICE,k);
    else {
        printf("  iifname \"%s\" ",p.wan);
        if (r==IOT) printf("%s saddr %s ",family(k),p.cloud[k]);
    }
    dst(r,k);
    puts("accept");
}
// Only the single approved role and the exact pre-NAT destination qualify.
// Unrelated redirects and plain connections to the listener are not eligible.
static bool transparent(void) { return p.redirect && p.dns && p.live[WORK]; }
static void redirection(void)
{
    if (!transparent()) return;
    puts(" chain intercept {\n  type nat hook prerouting priority -105; policy accept;");
    for (unsigned k=0;k<2;k++) {
        src(WORK,k);
        printf("%s daddr %s tcp dport 443 ct direction original redirect to :7892\n",
               family(k),p.cloud[k]);
    }
    puts(" }");
}
static void translated(bool reply)
{
    if (!transparent()) return;
    for (unsigned k=0;k<2;k++) {
        if (reply) dst(WORK,k);
        else src(WORK,k);
        printf("ct status dnat ct original %s daddr %s ct original proto-dst 443 ",
               family(k),p.cloud[k]);
        if (reply)
            puts("ct direction reply ct state established tcp sport 7892 accept");
        else
            puts("ct direction original tcp dport 7892 accept");
    }
}
static void paths(unsigned k)
{
    cross(ADMIN,k,"tcp",445,true);
    cross(ADMIN,k,"tcp",8443,true);
    cross(WORK,k,"tcp",445,true);
    cross(REMOTE,k,"tcp",8443,true);
    if (p.direct && p.dns) {
        cross(ADMIN,k,"tcp",80,false);
        cross(ADMIN,k,"tcp",443,false);
        cross(ADMIN,k,"udp",443,false);
        cross(WORK,k,"tcp",80,false);
        cross(WORK,k,"tcp",443,false);
        cross(GUEST,k,"tcp",80,false);
        cross(GUEST,k,"tcp",443,false);
        cross(GUEST,k,"udp",443,false);
        cross(IOT,k,"tcp",443,false);
    }
    puts("  counter name cross drop\n }");
}
static void underlay(bool output)
{
    for (unsigned i=0;i<p.peers;i++) {
        const char *af=family(p.zt[i].k);
        const char *src=output ? p.zt[i].local : p.zt[i].peer;
        const char *dst=output ? p.zt[i].peer : p.zt[i].local;
        // Stock ZeroTier binds a privileged daemon socket. The socket
        // UID alone is not a peer identity. Both addresses, interface,
        // transport ports and the distinct TAP policy remain mandatory.
        printf("  %sifname \"%s\" %s saddr %s %s daddr %s "
               "udp sport 9993 udp dport 9993 ct state { new, established } "
               "fib daddr type %s %saccept\n",
               output ? "o" : "i",p.wan,af,src,af,dst,
               output ? "unicast" : "local",output ? "meta skuid 0 " : "");
    }
}
static void emit(void)
{
    printf("# AX6NET1 version %u\n", (unsigned)p.version);
    puts("destroy table inet ax6_guard_net\ndestroy table bridge ax6_guard_l2");
    puts("table inet ax6_guard_net {\n counter local {}\n counter cross {}\n counter outblock {}\n counter preblock {}\n counter through {}");
    for (unsigned r=0;r<ROLES;r++) if (p.live[r])
        for (unsigned k=0;k<2;k++) sets(r,k);

    ports();

    // After conntrack, before mangle, TPROXY and dstnat. Never depend on an
    // HTTP body or SNI. 53 and explicit proxy ingress must have a local target.
    puts(" chain original {\n  type filter hook prerouting priority -165; policy accept;\n  iifname \"lo\" return");
    printf("  iifname \"%s\" return\n",p.wan);
    puts("  meta l4proto { tcp, udp } th dport 853 counter name preblock drop"
         "\n  meta l4proto { tcp, udp } th dport { 53, 7890 } fib daddr type != local counter name preblock drop\n }");
    redirection();
    puts(" chain incoming {\n  type filter hook input priority -15; policy drop;"
         "\n  iifname \"lo\" accept"
         "\n  ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
         "\n  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept"
         "\n  icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"
         "\n  udp sport 68 udp dport 67 accept"
         "\n  udp sport 546 udp dport 547 accept");
    printf("  iifname \"%s\" udp sport 67 udp dport 68 accept\n"
           "  iifname \"%s\" udp sport 547 udp dport 546 accept\n"
           "  iifname \"%s\" ct direction reply ct state established udp sport 123 accept\n",
           p.wan, p.wan, p.wan);
    puts("  ct state invalid counter name local drop");
    translated(false);
    puts("  ct status dnat counter name local drop");
    underlay(false);
    for (unsigned k=0;k<2;k++) local_rules(k,false);
    puts("  counter name local drop\n }");

    // Re-evaluate the live service graph for every forwarded packet. No broad
    // established/related exception; an old return path loses its permission too.
    // Avoid walking every IPv4 tuple for an IPv6 packet. Both paths recheck
    // the current authority even after conntrack reports an established flow.
    puts(" chain forward6 {");
    paths(1);
    puts(" chain path {\n  type filter hook forward priority -15; policy drop;"
         "\n  counter name through"
         "\n  ct state invalid counter name cross drop"
         "\n  ct status dnat counter name cross drop"
         "\n  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } ct state related accept"
         "\n  icmp type { destination-unreachable, time-exceeded, parameter-problem } ct state related accept"
         "\n  meta nfproto ipv6 goto forward6");
    paths(0);
    puts(" chain egress {\n  type filter hook output priority -15; policy drop;"
         "\n  oifname \"lo\" meta skuid != 51951 meta skuid != 51952 accept"
         "\n  oifname \"lo\" ct direction reply ct state established accept"
         "\n  oifname \"lo\" ip daddr 127.0.0.1 meta skuid 51952 meta l4proto { tcp, udp } th dport 7874 ct direction original accept"
         "\n  oifname \"lo\" ip6 daddr ::1 meta skuid 51952 meta l4proto { tcp, udp } th dport 7874 ct direction original accept"
         "\n  ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
         "\n  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept"
         "\n  icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"
         "\n  udp sport 67 udp dport 68 accept"
         "\n  udp sport 547 udp dport 546 accept");
    printf("  oifname \"%s\" meta skuid 0 udp sport 68 udp dport 67 accept\n"
           "  oifname \"%s\" meta skuid 0 udp sport 546 udp dport 547 accept\n"
           "  oifname \"%s\" meta skuid 0 ct direction original udp dport 123 accept\n"
           "  oifname \"%s\" meta skuid 123 ct direction original udp dport 123 accept\n",
           p.wan, p.wan, p.wan, p.wan);
    puts("  ct state invalid counter name outblock drop");
    translated(true);
    puts("  ct status dnat counter name outblock drop");
    underlay(true);
    for (unsigned k=0;k<2;k++) local_rules(k,true);
    puts("  counter name outblock drop\n }\n}");
    puts("table bridge ax6_guard_l2 {\n counter peers {}");
    /* P2-3: keep revoked IOT/GUEST MACs isolated at L2 rather than releasing them. */
    bool has_l2_iso = false;
    for (unsigned i=0;i<p.devices;i++) {
        if (p.dev[i].role==IOT || p.dev[i].role==GUEST) { has_l2_iso = true; break; }
    }
    if (has_l2_iso) {
        printf(" set l2_isolated { type ether_addr; elements = { ");
        bool first=true;
        for (unsigned i=0;i<p.devices;i++) {
            const struct device *d=&p.dev[i];
            if (d->role!=IOT && d->role!=GUEST) continue;
            printf("%s%s",first?"":", ",d->mac);
            first=false;
        }
        puts(" }; }");
    }
    puts(" chain path {\n  type filter hook forward priority -15; policy accept;");
    if (has_l2_iso)
        puts("  ether saddr @l2_isolated counter name peers drop\n  ether daddr @l2_isolated counter name peers drop");
    for (unsigned i=0;i<p.ports;i++)
        printf("  iifname \"%s\" counter name peers drop\n  oifname \"%s\" counter name peers drop\n",
               p.port[i],p.port[i]);
    puts(" }\n}");
}
int main(int argc,char **argv)
{
    if (argc!=2 || (!equal(argv[1],"check") && !equal(argv[1],"compile"))) return 64;
    if (!parse()) return 65;
    if (equal(argv[1],"check")) puts("VALID");
    else emit();
    return fflush(stdout) || ferror(stdout) ? 74 : 0;
}
