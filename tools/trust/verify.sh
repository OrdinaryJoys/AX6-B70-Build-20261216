#!/bin/sh
# Stock sysupgrade admission only. Never installs, changes flags or contacts a device.
set -eu
set -o pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/usr/sbin:/bin:/sbin
deny() { printf 'AX6 trust rejected %s\n' "$1" >&2; exit 1; }
regular() { [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ]; }
hash() {
    local h
    h=$(sha256sum < "$1") || return 1
    h=${h%% *}
    [ "${#h}" = 64 ] || return 1
    printf '%s\n' "$h"
}
[ "$#" -eq 1 ] || deny invocation
image=$1
case "$image" in /*) ;; *) deny path ;; esac
regular "$image" || deny image
root=/rom/etc/ax6-trust
clock=/var/run/ax6-trusted-time
for t in /usr/bin/usign /usr/bin/ucert /usr/bin/fwtool; do [ -x "$t" ] || deny tool; done
for f in anchor policy policy.a.sig policy.b.sig a.pub b.pub; do regular "$root/$f" || deny input; done
tmp=$(mktemp -d /tmp/ax6-auth.XXXXXX) || deny temporary
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
# Require an external, boot-scoped synchronization witness. Never set it here.
regular "$clock" || deny time-source
{
    read -r boot tick stamp extra || deny time-format
    taildata=''
    if IFS= read -r taildata || [ -n "$taildata" ]; then deny time-format; fi
} < "$clock"
read -r current < /proc/sys/kernel/random/boot_id || deny boot
[ "$boot" = "$current" ] && [ -z "$extra" ] || deny boot
read -r up _ < /proc/uptime || deny uptime
up=${up%%.*}
now=$(date +%s) || deny time
for n in "$tick" "$stamp" "$up" "$now"; do
    case "$n" in ''|*[!0-9]*|0?*|???????????*) deny clock ;; esac
done
age=$((up - tick))
delta=$((now - stamp - age))
[ "$age" -ge 0 ] && [ "$age" -le 300 ] && [ "$delta" -ge -3 ] && [ "$delta" -le 3 ] || deny stale-clock

# Both independent policy roles sign the identical raw bytes.
for role in a b; do
    usign -V -m "$root/policy" -x "$root/policy.$role.sig" -p "$root/$role.pub" >/dev/null || deny "role-$role"
done
a=$(usign -F -p "$root/a.pub") || deny role-a
b=$(usign -F -p "$root/b.pub") || deny role-b
[ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ] || deny distinct-roles
digest=$(hash "$image") || deny digest
catalog=$(hash "$root/policy") || deny catalog
# All identities are strings. Prefix comparisons to prevent awk numeric coercion.
awk -v now="$now" -v img="$digest" -v table="$catalog" -v a="$a" -v b="$b" '
function hex(s,n) {return length(s)==n && s~/^[0-9a-f]+$/}
function num(s) {return length(s)<=10 && s~/^[1-9][0-9]*$/}
function reject() {bad=1; exit 1}
{
    c=$1; for(i=2;i<=NF;i++) c=c " " $i
    if (("x" c)!=("x" $0)) reject()
}
NR==1 {
    if (FNR!=1 || NF!=4 || $1!="anchor" || !num($2) || !num($3) || !hex($4,64) || "x"$4!="x"table) reject()
    epoch=$2; floor=$3; next
}
NR==2 {
    if (FNR!=1 || NF!=6 || $1!="ax6-v1" || $2!="redmi,ax6-stock" || !num($3) || $3!=epoch ||
        !num($4) || !num($5) || now<$4 || now>=$5 || $6!~/^(single|overlap|retired)$/) reject()
    phase=$6; next
}
$1=="root" {
    k="x"$3
    if (FNR<2 || images || NF!=6 || $2!~/^(current|prior|revoked)$/ || !hex($3,16) || !hex($4,64) ||
        k=="x"a || k=="x"b || !num($5) || !num($6) || $5+0>=$6+0 || (k in role) || seen["x"$4]++) reject()
    role[k]=$2; key[k]=$4; live[k]=(now+0>=$5+0 && now+0<$6+0)
    counts[$2]++; next
}
$1=="image" {
    images++; k="x"$2
    if (NF!=6 || !(k in role) || !hex($3,64) || !hex($4,64) || !num($5) ||
        $6!~/^r[0-9]+-[a-f0-9]+$/ || length($6)>64 || dup["x"$3]++) reject()
    if ("x"$3=="x"img) {
        if (role[k]=="revoked" || !live[k] || $5+0<floor+0) reject()
        matchrow=$2 " " key[k] " " $4 " " $5 " " $6
    }
    next
}
{reject()}
END {
    if (bad || NR<4 || !("x" img in dup) || !length(matchrow) || counts["current"]!=1 ||
        counts["prior"]+0!=(phase=="overlap") || counts["revoked"]+0!=(phase=="retired")) exit 1
    print matchrow
}' "$root/anchor" "$root/policy" >"$tmp/selection" || deny policy
read -r fp keysha certsha serial rev <"$tmp/selection" || deny record
key="$root/$fp.pub"
regular "$key" || deny root
[ "$(hash "$key")" = "$keysha" ] && [ "$(usign -F -p "$key")" = "$fp" ] || deny root-identity
fwtool -q -s "$tmp/ucert" "$image" || deny missing-signature
[ "$(hash "$tmp/ucert")" = "$certsha" ] || deny certificate
fwtool -q -T -s /dev/null "$image" | ucert -V -m - -c "$tmp/ucert" -p "$key" >/dev/null || deny signature
fwtool -q -i "$tmp/meta" "$image" || deny metadata
field() { jsonfilter -i "$tmp/meta" -e "$1"; }
[ "$(field '@.compat_version')" = 1.0 ] &&
[ "$(field '@.version.revision')" = "$rev" ] &&
[ "$(field '@.version.target')" = qualcommax/ipq807x ] &&
[ "$(field '@.version.board')" = redmi_ax6-stock ] &&
[ "$(field '@.supported_devices[*]')" = redmi,ax6-stock ] || deny identity
[ "$(hash "$image")" = "$digest" ] || deny changed
printf 'AX6-VERIFIED %s %s %s %s %s\n' "$digest" "$fp" "$keysha" "$serial" "$rev"
