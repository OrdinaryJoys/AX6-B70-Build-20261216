#!/usr/bin/env python3
"""Test the assembled dispatcher and proxy wrapper using inert leaf functions."""
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

source = Path(sys.argv[1]).read_text()
shell = shlex.split(os.environ.get('AX6_TEST_SHELL', '/bin/bash'))


def function(name):
    anchor = '\n' + name + '()\n{\n'
    if source.count(anchor) != 1:
        raise SystemExit('unexpected function: ' + name)
    start = source.index(anchor)
    return source[start:source.index('\n}', start) + 2] + '\n'


dispatcher = function('reload_service')
for base in ('fake-ip', 'redir-host'):
    for suffix, tun in (('', ''), ('-tun', '1'), ('-mix', '2')):
        probe = function('do_run_mode') + r'''
uci_get_config() { echo unexpected; }
en_mode_tun=2
do_run_mode
printf '%s/%s' "$en_mode" "$en_mode_tun"
'''
        result = subprocess.run(shell + ['-c', probe], text=True, capture_output=True, timeout=5,
                                env=dict(os.environ, AX6_EFFECTIVE_PAYLOAD=f'en_mode={base}{suffix}\nipv6_enable=1'))
        if result.returncode or result.stdout != base+'/'+tun:
            raise SystemExit(f'published mode mismatch for {base}{suffix}: {result}')
if dispatcher.count('9>>/tmp/ax6-openclash-reload.lock') != 1:
    raise SystemExit('unexpected reload lock')
dispatcher = dispatcher.replace('9>>/tmp/ax6-openclash-reload.lock', '9>>"$LOCK"')
start = function('service_started')
begin = start.index('      (\n         ax6_apply_lock_held=0\n')
child = start[begin:start.index('      ) </dev/null >/dev/null 2>&1 &\n', begin)+len('      ) </dev/null >/dev/null 2>&1 &\n')]
fixture = (function('ax6_proxy_apply_firewall') + dispatcher +
           function('ax6_job_stop_matches') + function('ax6_retry_route_wait') + function('ax6_retry_locked') + function('ax6_tun_wait_action') + function('ax6_tun_wait_locked') +
           function('ax6_state_valid_request') + function('ax6_state_stamp_locked') +
           function('ax6_state_matches').replace('ax6_state_matches()', 'real_state_matches()', 1) +
           function('check_core_status') + 'launch() {\n' + child + 'wait "$!"\n}\n') + r'''
event() { printf '%s' "$1" >> "$TRACE"; }
LOG_OUT() { :; }
LOG_ERROR() { case "$*" in *'background startup'*) event E ;; esac; }
LOG_TIP() { event Y; }
LOG_WARN() { :; }
sleep() {
    [ -n "$WAIT" ] || return 0
    # Either descriptor leaking across sleep would block stop or publication.
    (: >&7) 2>/dev/null && event X
    (: >&8) 2>/dev/null && event X
    case "$1" in
       1) TUN_WAIT=301
          [ "$WAIT" != stop-before-retry ] || stopped=1
          [ "$WAIT" != stale-retry ] || write_state "$other_request" ;;
    esac
}
date() { echo 100; }
flock() { [ "$WAIT:$2" != busy-state:7 ]; }
write_state() {
    printf '%s\n' "$AX6_EFFECTIVE_PAYLOAD" "generation=$AX6_EFFECTIVE_GEN" "applied=" \
        "published_at=$AX6_EFFECTIVE_TIME" "request_id=$1" "owner=$AX6_EFFECTIVE_OWNER" \
        > "$AX6_FW_EFFECTIVE_STATE" || exit 81
}
ax6_state_matches() {
    # One event per admission. A stale request has to fail BOTH real
    # comparisons, with and without the sibling's applied confirmation.
    [ -n "$2" ] || event B
    case "$WAIT:$TUN_WAIT" in
       stop-link:0|stop-retry:301) stopped=1 ;;
    esac
    real_state_matches "$@"
}
ax6_state_commit() { event X; return 1; }
pidof() { [ "$alive" = 1 ] && echo 77; }
get_config() { event G; enable=$ENABLED; return "$PUB"; }
ax6_fw4_budget_ok() { return 0; }
ax6_apply_lock_acquire() {
    [ "$held" = 1 ] && return 0
    event L; alive=$AFTER_LOCK; held=1; return "$ADMIT"
}
ax6_clear_effective_state_applied() { event C; return "$CLEAR"; }
revert_firewall() { event R; }
revert_dnsmasq() { event D; return "$DNS"; }
do_run_mode() { event M; }
set_firewall() { event F; alive=$AFTER_INSTALL; return "$INSTALL"; }
ax6_reload_reassert_tun_policy() { event T; return "$TUN"; }
ax6_mark_effective_state_applied() { event S; return "$STAMP"; }
ax6_close_fd_if_open() { :; }
ax6_stop_token_changed() { [ "$stopped" = 1 ]; }
check_mod() { :; }
ip() {
    case "$*" in
       'route list'|'-6 route list') [ -n "$WAIT" ] && [ "$ready" = 0 ] || echo utun ;;
       'link set utun up'|'-6 link set utun up') event U; return 1 ;;
       *) return 1 ;;
    esac
}
ax6_submit_retry() { ax6_new_tx=next; event K; }
ax6_core_wait() {
    case "$WAIT" in
        cancel-poll) stopped=1 ;;
        dead-poll) alive=0 ;;
        timeout-poll) : ;;
        *) ready=1 ;;
    esac
}
ax6_worker_tx=initial
curl() { echo 200; }
start_fail() { exit 77; }
change_dnsmasq() { event N; return "$DNS"; }
write_run_quick() { event Q; return 1; }
held=0
ready=0
AX6_EFFECTIVE_REQUEST=11111111-1111-4111-8111-111111111111
other_request=22222222-2222-4222-8222-222222222222
AX6_EFFECTIVE_OWNER=$1
AX6_EFFECTIVE_TIME=10
AX6_EFFECTIVE_HINT=
if [ "$WAIT" = stale-link ]; then
    write_state "$other_request"
else
    write_state "$AX6_EFFECTIVE_REQUEST"
fi
stopped=$STOP
en_mode_tun=$TUN4
ipv6_enable=$TUN6
ipv6_mode=3
lan_ip=127.0.0.1
alive=$INITIAL
if [ "$1" = start ]; then launch; exit $?; fi
reload_service "$1"
'''
payload = ("en_mode=fake-ip-tun\nipv6_enable=0\nipv6_mode=0\nenable_udp_proxy=1\n"
           "enable_v6_udp_proxy=0\nfakeip_range=0\nfakeip_range6=0\nfake_ip_range6_enable=0\n"
           "router_self_proxy=1\nenable_redirect_dns=1")
defaults = dict(AX6_EFFECTIVE_PAYLOAD=payload,
                AX6_EFFECTIVE_GEN=hashlib.sha256((payload+'\n').encode()).hexdigest(),
                ENABLED='1', INITIAL='1', AFTER_LOCK='1', AFTER_INSTALL='1',
                STOP='0', DNS='0', TUN4='1', TUN6='0', WAIT='',
                PUB='0', ADMIT='0', CLEAR='0', INSTALL='0', TUN='0', STAMP='0')
cases = [
    ('complete', {}, 0, 'GLMCRFTS'),
    ('disabled', {'ENABLED':'0'}, 0, 'G'),
    ('unknown', {'ENABLED':''}, 1, 'G'),
    ('no-core', {'INITIAL':'0'}, 1, 'G'),
    ('core-died-waiting', {'AFTER_LOCK':'0'}, 1, 'GL'),
    ('core-died-installing', {'AFTER_INSTALL':'0'}, 1, 'GLMCRFT'),
    ('publish', {'PUB':'33'}, 33, 'G'),
    ('locked', {'ADMIT':'14'}, 14, 'GL'),
    ('cannot-clear', {'CLEAR':'12'}, 12, 'GLMC'),
    ('cannot-install', {'INSTALL':'37'}, 37, 'GLMCRF'),
    ('tun-policy', {'TUN':'22'}, 22, 'GLMCRFT'),
    ('stamp-failed', {'STAMP':'23'}, 23, 'GLMCRFTS'),
]
matrices = dict(firewall=cases, manual=cases,
                revert=[('complete', {}, 0, 'GLCRD'), ('cannot-clear', {'CLEAR':'12'}, 12, 'GLC'),
                        ('core-died', {'AFTER_LOCK':'0'}, 1, 'GL'), ('dns', {'DNS':'19'}, 19, 'GLCRD')],
                restore=[('disabled', {'ENABLED':'0'}, 0, 'G'),
                         ('unknown', {'ENABLED':''}, 1, 'G'),
                         ('missing-core', {'INITIAL':'0'}, 1, 'G')], start=[])
for mode in ('start', 'restore'):
    prefix = 'GM' if mode == 'restore' else ''
    dns = 'N'
    for name, env, rc, calls in [
        ('complete', {}, 0, 'LCRT'+dns+'FSYQ'),
        ('v6-only', {'TUN4':'', 'TUN6':'1'}, 0, 'LCRT'+dns+'FSYQ'),
        ('no-tun', {'TUN4':'', 'TUN':'22'}, 0, 'LCR'+dns+'FSYQ'),
        ('wait-then-ready', {'WAIT':'retry'}, 0, 'BUBKLCRTNFSYQ'),
        ('cancel-poll', {'WAIT':'cancel-poll'}, 1, 'BUBK'),
        ('dead-poll', {'WAIT':'dead-poll'}, 1, 'BUBK'),
        ('timeout-poll', {'WAIT':'timeout-poll'}, 1, 'BUBKBKBK'),
        ('stop-before-link', {'WAIT':'retry', 'STOP':'1'}, 1, ''),
        ('busy-state', {'WAIT':'busy-state'}, 1, ''),
        ('stale-link', {'WAIT':'stale-link'}, 1, 'B'),
        ('stop-link', {'WAIT':'stop-link'}, 1, 'B'),
        ('stop-before-retry', {'WAIT':'stop-before-retry'}, 1, 'BU'),
        ('stale-retry', {'WAIT':'stale-retry'}, 1, 'BUB'),
        ('stop-retry', {'WAIT':'stop-retry'}, 1, 'BUB'),
        ('stopped', {'STOP':'1'}, 1, 'L'),
        ('superseded', {'CLEAR':'12'}, 12, 'LC'),
        ('policy', {'TUN':'22'}, 22, 'LCRT'),
        ('firewall', {'INSTALL':'37'}, 37, 'LCRT'+dns+'F'),
        ('lost-core', {'AFTER_INSTALL':'0'}, 1, 'LCRT'+dns+'F'),
        ('stamp', {'STAMP':'23'}, 23, 'LCRT'+dns+'FS'),
    ]:
        matrices[mode].append((name, env, rc, prefix+calls+('E' if mode == 'start' and rc else '')))
for mode in ('revert', 'restore'):
    matrices[mode].extend([
        ('stale-subscription-pid', {'AX6_SUB_CORE_PID':'78','AX6_JOB_STOP_EXPECTED':'absent'}, 1, ''),
        ('stale-subscription-stop', {'AX6_SUB_CORE_PID':'77','AX6_JOB_STOP_EXPECTED':'11 5'}, 1, ''),
        ('missing-subscription-stop', {'AX6_SUB_CORE_PID':'77'}, 1, ''),
    ])
matrices['start'].append(('dns', {'DNS':'19'}, 19, 'LCRTNE'))
matrices['restore'].append(('dns', {'DNS':'19'}, 19, 'GMLCRTN'))
with tempfile.TemporaryDirectory() as tmp:
    trace = Path(tmp)/'events'
    (Path(tmp)/'var/lock').mkdir(parents=True)
    log = Path(tmp)/'log'
    log.touch()
    for mode, matrix in matrices.items():
        for name, env, rc, calls in matrix:
            trace.write_text('')
            current = dict(os.environ, IPKG_INSTROOT=tmp, TRACE=str(trace), LOCK=tmp+'/lock', LOG_FILE=str(log),
                           AX6_STOP_TOKEN_FILE=tmp+'/stop',
                           AX6_APPLY_LOCK_FILE=tmp+'/apply', AX6_FW_EFFECTIVE_STATE=tmp+'/state',
                           AX6_FW_HEALTH_BIN='/bin/false', **{**defaults, **env})
            p = subprocess.run(shell + ['-c', fixture, 'fixture', mode], env=current,
                               cwd=tmp, capture_output=True, timeout=5, text=True)
            result = p.returncode, trace.read_text()
            if result != (rc, calls):
                raise SystemExit(f'{mode}/{name}: {result} expected {(rc,calls)} {p.stderr}')
            print(mode, name, *result)
