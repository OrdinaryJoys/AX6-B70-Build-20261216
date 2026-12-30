# shellcheck shell=busybox
# AX6 procd transaction. Embedded by the serialization injector, no standalone hook.
ax6_job_stop_matches()
{
   local path=${AX6_STOP_TOKEN_FILE:-/tmp/ax6-openclash-stop.token} observed=absent extra
   [ "${AX6_JOB_STOP_EXPECTED+x}" = x ] || return 0
   [ ! -L "$path" ] || return 1
   if [ -e "$path" ]; then
      [ -f "$path" ] || return 1
      {
         IFS= read -r observed || return 1
         if IFS= read -r extra || [ -n "$extra" ]; then return 1; fi
      } < "$path" || return 1
      case "$observed" in ''|*[!0-9\ ]*|*' '*' '*|' '*|*' ') return 1 ;; *' '*) ;; *) return 1 ;; esac
   fi
   [ "$AX6_JOB_STOP_EXPECTED" = "$observed" ]
}

# Read the original NUL-delimited values, including when a value contains
# newlines. No copies of the full process environment leave this shell.
ax6_process_tx()
{
   local field
   # Target ash supports NUL-delimited read. Verified with the ROM applet.
   # shellcheck disable=SC3045
   while IFS= read -r -d '' field; do
      [ "$field" != "$2" ] || return 0
   done < "/proc/$1/environ"
   return 1
}

ax6_watchdog_wait()
{
   local attempt=0 pid
   ax6_state_valid_request "$1" || return 1
   while [ "$attempt" -lt 12 ]; do
      ax6_stop_token_changed && return 1
      pid=$(ubus -t 2 call service list '{"name":"openclash-watchdog"}' 2>/dev/null |
         jsonfilter -e '@["openclash-watchdog"].instances["openclash-watchdog"].pid' 2>/dev/null)
      case "$pid" in ''|0*|1|*[!0-9]*) ;;
         *) ax6_process_tx "$pid" "AX6_WD_TX=$1" 2>/dev/null && return 0 ;;
      esac
      attempt=$((attempt + 1))
      [ "$attempt" -ge 12 ] || sleep 1
   done
   LOG_WARN "AX6 procd: watchdog generation unavailable"
   return 1
}

# Query only this service, never print the ubus response (contains credentials).
# A set/add can publish a new environment while the old PID is still alive.
ax6_core_read()
{
   local doc fields actual config
   doc=$(ubus -t 2 call service list '{"name":"openclash"}' 2>/dev/null) || return 1
   fields=$(printf '%s\n' "$doc" | jsonfilter \
      -e '@.openclash.instances.openclash.running' \
      -e '@.openclash.instances.openclash.pid' \
      -e '@.openclash.instances.openclash.incarnation' \
      -e '@.openclash.instances.openclash.env.AX6_CORE_TX' \
      -e '@.openclash.instances.openclash.command[6]' 2>/dev/null) || return 1
   {
      IFS= read -r actual && [ "$actual" = true ] &&
      IFS= read -r ax6_pid && IFS= read -r ax6_inc &&
      IFS= read -r ax6_seen && IFS= read -r config && ! IFS= read -r actual
   } <<AX6_DESCRIPTOR
$fields
AX6_DESCRIPTOR
   [ "$?" = 0 ] || return 1
   case "$ax6_pid" in ''|0*|1|*[!0-9]*) return 1 ;; esac
   case "$ax6_inc" in ''|0*|*[!0-9]*) return 1 ;; esac
   ax6_state_valid_request "$ax6_seen" || return 1
   [ -n "$config" ] && [ "$config" = "$CONFIG_FILE" ] &&
      ax6_process_tx "$ax6_pid" "AX6_CORE_TX=$ax6_seen" 2>/dev/null &&
      [ -x "$CLASH" ] && actual=$(readlink -f "/proc/$ax6_pid/exe") &&
      [ -n "$actual" ] && [ "$actual" = "$(readlink -f "$CLASH")" ]
}

ax6_core_wait()
{
   local attempt=0 ax6_pid ax6_inc ax6_seen
   ax6_state_valid_request "$1" || return 1
   while [ "$attempt" -lt 12 ]; do
      ax6_stop_token_changed && return 1
      if ax6_core_read && [ "$ax6_seen" = "$1" ] &&
         [ "$ax6_pid" != "$2" ] && [ "$ax6_inc" != "$3" ]; then
         ax6_stop_token_changed && return 1
         return 0
      fi
      attempt=$((attempt + 1))
      [ "$attempt" -ge 12 ] || sleep 1
   done
   LOG_WARN "AX6 procd: no matching running core after submission"
   return 1
}

ax6_define_core()
{
   ax6_state_valid_request "$1" && [ -s "$CONFIG_FILE" ] && [ -x "$CLASH" ] || return 1
   procd_open_instance "openclash" || return 1
   procd_set_param env SAFE_PATHS=/usr/share/openclash:/etc/ssl || return 1
   procd_append_param env CLASH_AGE_SECRET_KEY="$SECRET_KEY" || return 1
   procd_append_param env OIX_TOKEN="$OIX_TOKEN" || return 1
   procd_append_param env OIX_PARAMS="$OIX_PARAMS" || return 1
   # A changed environment makes procd restart an existing instance.
   # Changing only the instance data table does not restart this procd.
   procd_append_param env AX6_CORE_TX="$1" || return 1
   procd_set_param command /bin/sh -c 'exec "$1" -d "$2" -f "$3" >> "$4" 2>&1' ax6 "$CLASH" "$CLASH_CONFIG" "$CONFIG_FILE" "$LOG_FILE" || return 1
   procd_set_param user "root" || return 1
   procd_set_param group "nogroup" || return 1
   procd_set_param limits nproc="unlimited" as="unlimited" memlock="unlimited" nofile="1000000 1000000" || return 1
   procd_set_param respawn 300 5 3 || return 1
   procd_set_param stderr 1 || return 1
   procd_set_param no_new_privs 1 || return 1
   procd_close_instance
}

ax6_submit_retry()
{
   local ax6_pid ax6_inc ax6_seen ax6_request
   ax6_core_read || return 1
   [ -n "$ax6_worker_tx" ] && [ "$ax6_worker_tx" = "$ax6_seen" ] || return 1
   ax6_old_pid=$ax6_pid
   ax6_old_inc=$ax6_inc
   ax6_state_new_request && ax6_state_valid_request "$ax6_request" || return 1
   [ "$ax6_request" != "$ax6_seen" ] || return 1
   ax6_new_tx=$ax6_request
   # Keep the original job and its procd namespace isolated. rc.common's
   # shell wrappers return json_cleanup's status even when ubus fails.
   (
      ubus() { command ubus -t 2 "$@" || exit 1; }
      procd_open_service openclash "$initscript" || exit 1
      ax6_define_core "$ax6_new_tx" || exit 1
      ax6_stop_token_changed && exit 1
      procd_close_service add
   )
}

ax6_retry_locked()
{
   flock -n 6 || return 1
   ax6_tun_wait_locked retry 8>>"$ax6_mutex" 7>>"${ax6_effective_state}.lock"
}

# Poll rapidly only during the first seconds. A timeout permits the next
# bounded retry. Stop and core exit are cancellations, never retry permits.
ax6_retry_route_wait()
{
   local elapsed=0 delay=1
   while [ "$elapsed" -lt 300 ]; do
      ax6_stop_token_changed && return 1
      pidof clash >/dev/null 2>&1 || return 1
      $ip_ route list | grep -q utun && return 0
      [ "$elapsed" -lt 5 ] || delay=5
      sleep "$delay"
      elapsed=$((elapsed + delay))
   done
   return 0
}

# Job dispatch is acknowledged only for this exact request and applied
# generation. The asynchronous checker keeps running after a timeout. Do
# not retry a potentially delivered restart and do not keep the procd lock.
ax6_job_confirm()
{
   local attempt=0 file=${AX6_FW_EFFECTIVE_STATE:-/tmp/ax6-openclash-effective.state}
   local ax6_gen=$AX6_EFFECTIVE_GEN ax6_payload=$AX6_EFFECTIVE_PAYLOAD
   local ax6_pid ax6_inc ax6_seen
   ax6_close_fd_if_open 1000
   [ "$AX6_EFFECTIVE_OWNER" = start ] && [ "$AX6_EFFECTIVE_REQUEST" = "$ax6_start_expected" ] &&
      ax6_state_valid_request "$ax6_start_expected" || return 1
   while [ "$attempt" -lt 30 ]; do
      ax6_stop_token_changed && return 1
      [ -f "$file" ] && [ ! -L "$file" ] || return 1
      if ax6_state_matches "$file" "$ax6_gen" "$AX6_EFFECTIVE_TIME" "$ax6_start_expected" start; then
         ax6_core_read && [ "$ax6_seen" = "$ax6_start_expected" ] &&
            ax6_watchdog_wait "$ax6_start_expected" &&
            ax6_state_matches "$file" "$ax6_gen" "$AX6_EFFECTIVE_TIME" "$ax6_start_expected" start &&
            ! ax6_stop_token_changed
         return $?
      fi
      # Atomic replacement permits a pending -> applied transition between
      # the two reads. Recheck applied once before rejecting a changed owner.
      if ! ax6_state_matches "$file" "" "$AX6_EFFECTIVE_TIME" "$ax6_start_expected" start; then
         ax6_state_matches "$file" "$ax6_gen" "$AX6_EFFECTIVE_TIME" "$ax6_start_expected" start || return 1
      fi
      attempt=$((attempt + 1))
      [ "$attempt" -ge 30 ] || sleep 1
   done
   LOG_WARN "AX6 job: restart submitted, no confirmed firewall generation"
   return 1
}

# A package transition blocks unrelated service mutations while the init
# inode is replaced. Only the external coordinator can finish its own phase.
ax6_plugin_gate()
{
   local dir=/etc/ax6-openclash-transaction schema tx phase rest
   if [ ! -e "$dir/state" ] && [ ! -L "$dir/state" ]; then
      [ -z "${AX6_PLUGIN_TX:-}" ]
      return $?
   fi
   [ ! -L "$dir" ] && [ -f "$dir/state" ] && [ ! -L "$dir/state" ] || return 1
   if [ "$1" = stop ] && [ -z "${AX6_PLUGIN_TX:-}" ]; then
      # Record cancellation even when rc.common must not continue to kill.
      : > "$dir/cancel"
      return 1
   fi
   read -r schema tx phase rest < "$dir/state" || return 1
   [ "$schema" = v1 ] && [ -n "$tx" ] && [ "$tx" = "${AX6_PLUGIN_TX:-}" ] || return 1
   case "$1:$phase" in start:resuming|start:restoring-service|stop:stopping) ;; *) return 1 ;; esac
   [ ! -e "$dir/cancel" ] && [ "${AX6_JOB_STOP_EXPECTED+x}" = x ] &&
      flock -n 1000 && ax6_job_stop_matches
}
