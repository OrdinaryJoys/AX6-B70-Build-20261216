# SPDX-License-Identifier: GPL-2.0-only
"""Optional, fail-closed transformation of the exact R7 assembled fixture.

No I/O, activation, package injection or provisioning. The launchers below use
trusted, separately provisioned files. The opt-in profile excludes subscriptions
requiring environment secrets, TUN and general transparent interception.
"""
from hashlib import sha256

R7 = 'cd08b5f7fcdbf599b7d815e3895cc78627a7461e5611a3f9817984f88d829219'

ACCOUNT = r'''
ax6_guard_accounts()
{
   [ ! -L /etc/passwd ] && [ ! -L /etc/group ] || return 1
   awk -F: '
      ($1=="ax6proxy" || $3==51951) {
         if ($1!="ax6proxy" || $3!=51951 || $4!=51951 || $7!="/bin/false") bad=1
         proxy++
      }
      ($1=="ax6dns" || $3==51952) {
         if ($1!="ax6dns" || $3!=51952 || $4!=51952 || $7!="/bin/false") bad=1
         dns++
      }
      END { exit (bad || proxy!=1 || dns!=1) }
   ' /etc/passwd || return 1
   awk -F: '
      $4 ~ /(^|,)(ax6proxy|ax6dns)(,|$)/ { bad=1 }
      ($1=="ax6proxy" || $3==51951) {
         if ($1!="ax6proxy" || $3!=51951 || $4!="") bad=1
         proxy++
      }
      ($1=="ax6dns" || $3==51952) {
         if ($1!="ax6dns" || $3!=51952 || $4!="") bad=1
         dns++
      }
      END { exit (bad || proxy!=1 || dns!=1) }
   ' /etc/group
}
'''

CORE = ACCOUNT + r'''
ax6_define_core()
{
   ax6_state_valid_request "$1" && [ "$1" = "$AX6_JOINT_TX" ] || return 1
   case "$AX6_GUARD_MODE" in proxy|redirect) ;; *) return 1 ;; esac
   [ -z "$SECRET_KEY$OIX_TOKEN$OIX_PARAMS" ] || return 1
   [ "$(uci_get_config en_mode)" = redir-host ] || return 1
   [ "$enable_redirect_dns:$enable_udp_proxy:$enable_v6_udp_proxy:$router_self_proxy" = 0:0:0:0 ] || return 1
   [ -s "$CONFIG_FILE" ] && [ ! -L "$CONFIG_FILE" ] && [ -x "$CLASH" ] || return 1
   ax6_guard_accounts || return 1
   procd_open_instance "openclash" || return 1
   procd_set_param env SAFE_PATHS=/usr/share/openclash:/etc/ssl || return 1
   procd_append_param env AX6_CORE_TX="$1" AX6_GUARD_MODE="$AX6_GUARD_MODE" || return 1
   procd_set_param command /usr/libexec/ax6-guard-exec proxy "$CLASH" -d "$CLASH_CONFIG" -f "$CONFIG_FILE" || return 1
   procd_set_param user "ax6proxy" || return 1
   procd_set_param group "ax6proxy" || return 1
   procd_set_param limits nofile="8192 8192" || return 1
   procd_set_param no_new_privs 1 || return 1
   procd_close_instance
}'''

# A fixed, independently provisioned direct-exec resolver wrapper. The wrapper
# must exec its daemon in the foreground. Never reuse the root LAN DNS service.
RESOLVER = ACCOUNT + r'''
ax6_define_resolver()
{
   ax6_state_valid_request "$1" && [ "$1" = "$AX6_JOINT_TX" ] || return 1
   case "$AX6_GUARD_MODE" in proxy|redirect) ;; *) return 1 ;; esac
   ax6_guard_accounts && [ -x /usr/libexec/ax6-guard-resolver ] || return 1
   procd_open_instance "ax6-guard-resolver" || return 1
   procd_set_param env AX6_RESOLVER_TX="$1" AX6_GUARD_MODE="$AX6_GUARD_MODE" || return 1
   procd_set_param command /usr/libexec/ax6-guard-exec dns /usr/libexec/ax6-guard-resolver || return 1
   procd_set_param user "ax6dns" || return 1
   procd_set_param group "ax6dns" || return 1
   procd_set_param no_new_privs 1 || return 1
   procd_close_instance
}
'''


def _replace(s, name, block):
    anchor = '\n' + name + '()\n{\n'
    if s.count(anchor) != 1:
        raise ValueError('unexpected source layout')
    start = s.index(anchor)
    return s[:start] + '\n' + block + s[s.index('\n}', start)+2:]


def adapt(original):
    if type(original) is not bytes or sha256(original).hexdigest() != R7:
        raise ValueError('unverified baseline')
    s = _replace(original.decode(), 'ax6_define_core', CORE)
    s = _replace(s, 'ax6_state_new_request', r'''ax6_state_new_request()
{
   ax6_state_valid_request "$AX6_JOINT_TX" || return 1
   ax6_request=$AX6_JOINT_TX
}''')
    needle = '      [ -x "$CLASH" ] && actual=$(readlink -f "/proc/$ax6_pid/exe") &&'
    if s.count(needle) != 1:
        raise ValueError('unverified observer')
    return s.replace(needle, r'''      [ "$ax6_seen" = "$AX6_JOINT_TX" ] &&
      ax6_process_tx "$ax6_pid" "AX6_GUARD_MODE=$AX6_GUARD_MODE" 2>/dev/null &&
      awk '$1=="Uid:" && $2==51951 && $3==51951 && $4==51951 && $5==51951 {u=1}
           $1=="Gid:" && $2==51951 && $3==51951 && $4==51951 && $5==51951 {g=1}
           $1=="NoNewPrivs:" && $2==1 {p=1}
           END {exit(!u || !g || !p)}' "/proc/$ax6_pid/status" &&
''' + needle).encode()
