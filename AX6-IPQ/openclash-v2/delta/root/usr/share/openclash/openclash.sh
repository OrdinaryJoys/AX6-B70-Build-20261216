#!/bin/bash
# Inline Ruby snippets in this service contain UTF-8 source.
export LC_ALL=C.UTF-8
umask 077
set -f
. /lib/functions.sh
. /usr/share/openclash/ruby.sh
. /usr/share/openclash/openclash_ps.sh
. /usr/share/openclash/log.sh
. /usr/share/openclash/openclash_curl.sh
. /usr/share/openclash/uci.sh

# Use a stable inode. No other subscription or recovery may enter.
exec 1000>&-
exec 889>>"/tmp/lock/openclash_subs.lock" || exit 1
flock -n 889 || exit 1

# Let Bash keep the lock in a saved close-on-exec descriptor for the
# entire worker, including config/UCI, validation and commit helpers.
{
LOGTIME=$(echo $(date "+%Y-%m-%d %H:%M:%S"))
LOG_FILE="/tmp/openclash.log"
CRON_FILE="/etc/crontabs/root"
CONFIG_PATH=$(uci_get_config "config_path")
router_self_proxy=$(uci_get_config "router_self_proxy" || echo 1)
FW4=$(command -v fw4)
CLASH="/etc/openclash/clash"
CLASH_CONFIG="/etc/openclash"
restart=0
only_download=0
norestart=0
exit_code=0
[ "$2" = "norestart" ] && norestart=1

# AX6 subscription unwind
ax6_sub_gate=/tmp/lock/openclash_subs.maintenance
ax6_sub_pending=/tmp/lock/openclash_subs.pending
ax6_sub_watch=/tmp/lock/openclash_subs.watch

ax6_sub_start()
{
   local stat rest
   case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
   IFS= read -r stat < "/proc/$1/stat" || return 1
   rest=${stat##*) }
   [ "$stat" != "$rest" ] && [ "${stat%% *}" = "$1" ] || return 1
   # Only the state character and integer fields remain here.
   local IFS=' '
   set -- $rest
   case "$1" in R|S|D|I) ;; *) return 1 ;; esac
   case "${20:-}" in ''|*[!0-9]*) return 1 ;; esac
   printf '%s\n' "${20}"
}

ax6_sub_write()
{
   local tmp
   [ ! -d "$1" ] && [ ! -L "$1" ] || return 1
   tmp=$(mktemp "$1.XXXXXX") || return 1
   printf '%s\n' "$2" >"$tmp" && command mv -f "$tmp" "$1" && return 0
   rm -f "$tmp"
   return 1
}

ax6_sub_token()
{
   local token path=/tmp/ax6-openclash-stop.token
   [ ! -L "$path" ] || return 1
   if [ ! -e "$path" ]; then echo absent; return 0; fi
   [ -f "$path" ] || return 1
   local rest
   {
      IFS= read -r token && [[ "$token" =~ ^[0-9]+\ [1-9][0-9]*$ ]] || return 1
      if IFS= read -r rest || [ -n "$rest" ]; then return 1; fi
   } < "$path"
   printf '%s\n' "$token"
}

ax6_sub_pid()
{
   local reply running pid
   reply=$(ubus -t 5 call service list "{\"name\":\"$1\"}") || return 1
   running=$(printf '%s\n' "$reply" | jsonfilter -e "@['$1'].instances['$1'].running") &&
      [ "$running" = true ] || return 1
   pid=$(printf '%s\n' "$reply" | jsonfilter -e "@['$1'].instances['$1'].pid") || return 1
   case "$pid" in ''|*[!0-9]*|0*) return 1 ;; esac
   printf '%s\n' "$pid"
}

ax6_sub_watch_ready()
{
   local pid ticks registered
   [ -f "$ax6_sub_watch" ] && [ ! -L "$ax6_sub_watch" ] &&
      IFS= read -r registered < "$ax6_sub_watch" &&
      pid=$(ax6_sub_pid openclash-watchdog) && ticks=$(ax6_sub_start "$pid") &&
      [ "$registered" = "$pid:$ticks" ]
}

ax6_sub_identity()
{
   local boot token pid ticks
   IFS= read -r boot < /proc/sys/kernel/random/boot_id &&
      [ "${#boot}" = 36 ] && token=$(ax6_sub_token) &&
      [ "$(uci_get_config enable)" = 1 ] &&
      pid=$(ax6_sub_pid openclash) && [ "$(pidof clash)" = "$pid" ] &&
      ticks=$(ax6_sub_start "$pid") && [ "$token" = "$(ax6_sub_token)" ] || return 1
   printf 'v1:%s:%s:%s:%s\n' "$boot" "$pid" "$ticks" "$token"
}

ax6_sub_same()
{
   local now
   now=$(ax6_sub_identity) && [ -n "$now" ] && [ "$now" = "$ax6_sub_owner" ]
}

ax6_sub_reload()
{
   # rc.common may have to wait for another start/stop. Validate the same
   # owner again in reload_service once procd and reload locks are held.
   local identity=${ax6_sub_owner#v1:*:}
   AX6_JOB_STOP_EXPECTED="${ax6_sub_owner##*:}" AX6_SUB_CORE_PID="${identity%%:*}" \
      /etc/init.d/openclash reload "$1" 5>&- 8>&- 889>&- 1000>&- >/dev/null 2>&1
}

ax6_sub_recover_locked()
{
   local quarantined="$ax6_sub_pending.failed"
   [ -f "$ax6_sub_pending" ] && [ ! -L "$ax6_sub_pending" ] || return 1
   # One orphan attempt, never an unbounded retry. A failed, interrupted or
   # superseded recovery leaves evidence but cannot run again on another core.
   [ ! -e "$quarantined" ] && [ ! -L "$quarantined" ] &&
      command mv -f "$ax6_sub_pending" "$quarantined" || return 1
   ax6_sub_owner=$(ax6_sub_identity) &&
      printf '%s\n' "$ax6_sub_owner" | cmp -s "$quarantined" - &&
      ax6_sub_same && ax6_sub_reload restore && ax6_sub_same &&
      rm -f "$quarantined"
}

ax6_sub_recover()
{
   flock -n 8 && ax6_sub_recover_locked 8>&- 889>&-
}

ax6_sub_unwind()
{
   local failed=0
   ax6_sub_cleaning=1
   if [ "$ax6_sub_restore" = 1 ]; then
      ax6_sub_restore=0
      if ! ax6_sub_same || ! ax6_sub_reload restore || ! ax6_sub_same ||
         ! rm -f "$ax6_sub_pending"; then
         LOG_ERROR "AX6 subscription: restore failed or core superseded"
         failed=1
      fi
   fi
   ax6_sub_cleaning=0
   [ "$failed" = 0 ] && [ "$ax6_sub_abort" = 0 ] || {
      ax6_sub_abort=1
      exit_code=1
      return 1
   }
}

ax6_sub_publish()
{
   # Guard performs the verified same-directory write under its writer lock.
   # Do not create a second, untracked raw file in persistent storage.
   [ "$CFG_FILE" = "$ax6_sub_dir/stage.yaml" ] &&
      [ -f "$CFG_FILE" ] && [ -s "$CFG_FILE" ] && [ ! -L "$CFG_FILE" ] || return 1
   if [ "$ax6_direct" = 1 ] && ! ax6_sub_same; then return 1; fi
   local need=0
   if [ "$CONFIG_FILE" = "$CONFIG_PATH" ]; then
      need=2
      if [ "$norestart" = 0 ] && [ "$(uci_get_config enable)" = 1 ] && pidof clash >/dev/null; then
         need=1
      fi
   fi
   [ "${AX6_JOB_ACTIVE:-0}" = 1 ] && ax6_job_self && [ "$AX6_JOB_SELF" = "$AX6_JOB_PID" ] || return 1
   ax6_job_tx arm 0 || return 1
   /usr/sbin/ax6-guard-v2 oc-publish "$CFG_FILE" "$CONFIG_FILE" "$need" "$AX6_JOB_PID:$AX6_JOB_START" || return 1
   if [ "$need" = 1 ]; then
      ax6_job_tx changed 1 || return 1
      AX6_JOB_COMMITTED=1
      restart=1
   else
      ax6_job_tx changed 0 || return 1
      if [ "$need" = 2 ]; then ax6_sub_staged=1; fi
   fi
   rm -f "$CFG_FILE"
}

ax6_sub_exit()
{
   local status="$1"
   ax6_sub_cleaning=1
   trap - EXIT
   trap 'ax6_sub_abort=1; status=1' HUP INT TERM
   ax6_sub_unwind || status=1
   if [ "$ax6_sub_abort" = 1 ]; then status=1; restart=0; fi
   if [ -n "$ax6_sub_dir" ]; then
      # Keep globbing off for subscription processing. A killed in-place
      # filter may leave a second regular file beside stage.yaml.
      (
         set +f
         rm -f "$ax6_sub_dir"/[!.]* &&
            rm -f "$ax6_sub_dir/.ax6-owner" &&
            rmdir "$ax6_sub_dir"
      ) || status=1
   fi
   if [ "$status" != 0 ]; then AX6_JOB_ABORT=1; fi
   local ax6_exit_owner="$AX6_JOB_PID:$AX6_JOB_START"
   unset AX6_SUB_OWNER
   if [ "$status" != 0 ]; then restart=0; fi
   if [ "$restart" = 1 ]; then export AX6_SUB_OWNER="$ax6_exit_owner"; fi
   dec_job_counter_and_restart "$restart" 889>&- 1000>&- || status=1
   if [ "$status" = 0 ] && [ "$ax6_sub_staged" = 1 ]; then
      /usr/sbin/ax6-guard-v2 oc-defer "$ax6_exit_owner" || status=1
   fi
   if [ "$status" != 0 ] || [ "$ax6_sub_staged" != 1 ]; then
      if [ -e /etc/openclash/config/.ax6-transaction/intent ]; then
         /usr/sbin/ax6-guard-v2 oc-unwind "$ax6_exit_owner" || status=1
      fi
   fi
   exit "$status"
}

ax6_sub_paused()
{
   ax6_sub_watch_ready && ax6_sub_owner=$(ax6_sub_identity) &&
      ax6_sub_write "$ax6_sub_pending" "$ax6_sub_owner" || return 1
   ax6_sub_restore=1
   if ! ax6_sub_same || ! ax6_sub_reload revert || ! ax6_sub_same; then
      ax6_sub_abort=1
   else
      sleep 3
      if ax6_sub_same; then config_download; else ax6_sub_abort=1; fi
   fi
   ax6_sub_unwind
}

ax6_sub_direct()
{
   # The parent holds the locks. No service, download or helper inherits them.
   flock -n 8 && ax6_sub_paused 8>&- 889>&-
}

ax6_sub_restore=0
ax6_sub_abort=0
ax6_sub_cleaning=0
ax6_sub_staged=0
ax6_sub_dir=
if [ -e "$ax6_sub_pending.failed" ] || [ -L "$ax6_sub_pending.failed" ]; then
   /usr/sbin/ax6-guard-event subscription || exit 1
   LOG_ERROR "AX6 subscription recovery quarantined"
   exit 1
fi
if [ -e "$ax6_sub_pending" ] || [ -L "$ax6_sub_pending" ]; then
   /usr/sbin/ax6-guard-event subscription || exit 1
   ax6_sub_recover 8>>"$ax6_sub_gate" || {
      LOG_ERROR "AX6 subscription: orphan restore blocked; inspect pending state"
      exit 1
   }
fi
if [ -e /etc/openclash/config/.ax6-transaction/intent ]; then
   /usr/sbin/ax6-guard-event subscription || exit 1
fi
if [ -d /etc/openclash/config/.ax6-transaction ] || [ -d /tmp/ax6-guard-v2/oc-scratch ]; then
   /usr/sbin/ax6-guard-v2 oc-recover || exit 1
fi
[ "$1" != --ax6-recover ] || exit 0

# Resolve the complete target set before any transfer. Accept the three
# documented forms and reject ambiguous aliases/duplicate destinations.
ax6_sections='|'
ax6_names='|'
ax6_bad_target=0
ax6_select()
{
   local key="$1" selected_addr selected_name selected_enabled
   config_get selected_name "$key" name config
   config_get_bool selected_enabled "$key" enabled 1
   if [ -n "$2" ]; then
      [ "$2" = "$selected_name" ] || [ "$2" = "$selected_name.yaml" ] ||
         [ "$2" = "/etc/openclash/config/$selected_name.yaml" ] || return 0
      [ "$ax6_sections" = '|' ] || { ax6_bad_target=1; return 1; }
   else
      [ "$selected_enabled" = 1 ] || return 0
   fi
   config_get selected_addr "$key" address
   [[ "$selected_name" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] &&
      [ -n "$selected_addr" ] || { ax6_bad_target=1; return 1; }
   case "$ax6_names" in *"|$selected_name|"*) ax6_bad_target=1; return 1 ;; esac
   ax6_names="$ax6_names$selected_name|"
   ax6_sections="$ax6_sections$key|"
}
[ "$#" -le 2 ] && { [ "$#" -lt 2 ] || [ "$2" = norestart ]; } || exit 1
if [ -n "${AX6_SUB_PREVIEW:-}" ]; then
   [[ "$AX6_SUB_PREVIEW" =~ ^/tmp/ax6_edit_[a-z0-9_]{8}$ ]] &&
      [ "$norestart" = 1 ] && [ -n "$1" ] && [ -O "$AX6_SUB_PREVIEW" ] &&
      [ ! -L "$AX6_SUB_PREVIEW" ] && [ ! -e "$AX6_SUB_PREVIEW/verified.yaml" ] || exit 1
   UCI_CONFIG_DIR="$AX6_SUB_PREVIEW" config_load openclash || exit 1
else
   config_load openclash || exit 1
fi
config_foreach ax6_select config_subscribe "$1"
[ "$ax6_bad_target" = 0 ] || exit 1
if [ "$ax6_sections" = '|' ]; then
   [ -z "$1" ] || exit 1
   exit 0
fi
/usr/sbin/ax6-guard-event subscription || exit 1
inc_job_counter || exit 1
trap 'ax6_sub_exit "$?"' EXIT
trap 'ax6_sub_abort=1; [ "$ax6_sub_cleaning" = 1 ] || exit 1' HUP INT TERM
ax6_sub_dir=$(mktemp -d /tmp/ax6-openclash-sub.XXXXXX) || exit 1
exec 6>>"$ax6_sub_dir/.ax6-owner" || exit 1
# End AX6 subscription unwind

urlencode() {
   [ "$#" = 1 ] || return 1
   # No sensitive subscription URLs in arguments to external helpers.
   printf '%s' "$1" | ruby -e 'print STDIN.binmode.read.bytes.map { |b| (b.chr =~ /[a-zA-Z0-9._~-]/) ? b.chr : ("%%%02X" % b) }.join'
}

config_test()
{
   [ -z "$SECRET_KEY" ] || return 1
   (
      flock -n 7 || exit 1
      trap 'rm -f /tmp/ax6-openclash/check.yaml' EXIT
      ruby /usr/share/openclash/ax6-stage.rb subscription "$CFG_FILE" &&
         /usr/libexec/ax6-guard-exec check >/dev/null 2>&1
   ) 7>>/tmp/lock/ax6-core-check.lock
}

config_download()
{
   DOWNLOAD_URL=$subscribe_url
   if [ -n "$subscribe_url_param" ] && [ -n "$c_address" ]; then
      DOWNLOAD_URL="${c_address}${subscribe_url_param}"
   fi
   if [ -n "$SECRET_KEY" ]; then DOWNLOAD_RESULT=1; return 1; fi
   printf '%s\0%s\0%s' "$DOWNLOAD_URL" "$sub_ua" "$sub_headers" |
      /usr/sbin/ax6-guard-v2 oc-fetch "$CFG_FILE" 889>&- 1000>&-
   DOWNLOAD_RESULT=$?
   return "$DOWNLOAD_RESULT"
}

config_cus_up()
{
   [ -z "$subscribe_url_param" ] && [ "$only_download" = 0 ] || return 0
   [ -n "$key_match_param$key_ex_match_param" ] || return 0
   printf '%s\0%s' "$key_match_param" "$key_ex_match_param" |
      ruby /usr/share/openclash/ax6-stage.rb filter "$CFG_FILE"
}

config_su_check()
{
   if [ "$ax6_direct" = 1 ] && ! ax6_sub_same; then ax6_sub_abort=1; config_error; return 1; fi
   LOG_OUT "Config File Test Successful, Check If There is Any Update..."
   sed -i 's/!<str> /!!str /g' "$CFG_FILE" >/dev/null 2>&1 || { config_error; return 1; }
   config_cus_up && config_test || { config_error; return 1; }
   if [ -n "${AX6_SUB_PREVIEW:-}" ]; then
      ( set -C; cat "$CFG_FILE" > "$AX6_SUB_PREVIEW/verified.yaml" ) &&
         cmp -s "$CFG_FILE" "$AX6_SUB_PREVIEW/verified.yaml" || { config_error; return 1; }
      return 0
   fi
   if [ -f "$CONFIG_FILE" ]; then
      cmp -s "$CONFIG_FILE" "$CFG_FILE"
      local ax6_cmp=$?
      if [ "$ax6_cmp" -gt 1 ]; then config_error; return 1; fi
      if [ "$ax6_cmp" -ne 0 ]; then
         LOG_OUT "Config File【$name】Are Updates, Start Replacing..."
         ax6_sub_publish || { ax6_sub_abort=1; config_error; return 1; }
         LOG_OUT "Config File【$name】Update staged for confirmation."
      else
         LOG_OUT "Config File【$name】No Change, Do Nothing!"
         rm -rf "$CFG_FILE"
         return
      fi
   else
      LOG_OUT "Config File【$name】Download Successful, Start To Create..."
      ax6_sub_publish || { ax6_sub_abort=1; config_error; return 1; }
      LOG_OUT "Config File【$name】Update staged for confirmation."
   fi
}

config_error()
{
   LOG_ERROR "【$name】Update Error, Please Try Again Later..."
   rm -rf "$CFG_FILE" 2>/dev/null
   exit_code=1
}

config_download_direct()
{
   local ax6_direct=1
   if pidof clash >/dev/null && [ "$router_self_proxy" = 1 ]; then
      if ! ax6_sub_direct 8>>"$ax6_sub_gate"; then
         ax6_sub_abort=1
         config_error
         return 1
      fi

      if [ "$DOWNLOAD_RESULT" = 0 ] && [ -s "$CFG_FILE" ]; then
         config_su_check
      else
         config_error
      fi
   else
      config_error
   fi
}

server_key_match()
{
   local key_match key_word

   if [ -n "$(echo "$1" |grep "^ \{0,\}$")" ] || [ -n "$(echo "$1" |grep "^\t\{0,\}$")" ]; then
      return
   fi

   if [ -n "$(echo "$1" |grep "&")" ]; then
      key_word=$(echo "$1" |sed 's/&/ /g')
      for k in $key_word
      do
         if [ -z "$k" ]; then
            continue
         fi
         k="(?=.*$k)"
         key_match="$key_match$k"
      done
      key_match="^($key_match).*"
   else
      if [ -n "$1" ]; then
         key_match="($1)"
      fi
   fi

   if [ "$2" = "keyword" ]; then
      if [ -z "$key_match_param" ]; then
         key_match_param="$key_match"
      else
         key_match_param="$key_match_param|$key_match"
      fi
   elif [ "$2" = "ex_keyword" ]; then
        if [ -z "$key_ex_match_param" ]; then
         key_ex_match_param="$key_match"
      else
         key_ex_match_param="$key_ex_match_param|$key_match"
      fi
   fi
}

convert_custom_param()
{
   local p_name="${1%%=*}" p_value="${1#*=}" encoded
   [[ "$1" =~ ^[a-zA-Z0-9_]{1,64}=.+$ ]] || { ax6_bad_option=1; return 1; }
   case "$p_name" in
      url|target|config|include|exclude|emoji|list|sort|udp|scv|append_type|new_name|fdn|expand|classic|tfo|tls13)
         ax6_bad_option=1; return 1 ;;
   esac
   case "$append_custom_params" in *"&$p_name="*) ax6_bad_option=1; return 1 ;; esac
   encoded=$(urlencode "$p_value") || { ax6_bad_option=1; return 1; }
   append_custom_params="${append_custom_params}&${p_name}=$encoded"
}

build_sub_headers()
{
   if [ -z "$sub_headers" ]; then
      sub_headers="$1"
   else
      sub_headers="$sub_headers
$1"
   fi
}

sub_info_get()
{
   [ "$ax6_sub_abort" = 0 ] || return 1
   case "$ax6_sections" in *"|$1|"*) ;; *) return 0 ;; esac
   local ax6_bad_option=0
   local section="$1" subscribe_url template_path subscribe_url_param template_path_encode key_match_param key_ex_match_param c_address de_ex_keyword sub_ua sub_headers append_custom_params SECRET_KEY DOWNLOAD_URL DOWNLOAD_PARAM
   config_get_bool "enabled" "$section" "enabled" "1"
   config_get "name" "$section" "name" "config"
   config_get "sub_convert" "$section" "sub_convert" "0"
   config_get "address" "$section" "address" ""
   config_get "keyword" "$section" "keyword" ""
   config_get "ex_keyword" "$section" "ex_keyword" ""
   config_get_bool "keyword_option" "$section" "keyword_option" "1"
   config_get "emoji" "$section" "emoji" ""
   config_get "udp" "$section" "udp" ""
   config_get "skip_cert_verify" "$section" "skip_cert_verify" ""
   config_get "sort" "$section" "sort" ""
   config_get "convert_address" "$section" "convert_address" ""
   config_get "template" "$section" "template" ""
   config_get "node_type" "$section" "node_type" ""
   config_get "rule_provider" "$section" "rule_provider" ""
   config_get "tfo" "$section" "tfo" ""
   config_get "tls13" "$section" "tls13" ""
   config_get "custom_template_url" "$section" "custom_template_url" ""
   config_get "de_ex_keyword" "$section" "de_ex_keyword" ""
   config_get "sub_ua" "$section" "sub_ua" "clash-verge/v2.4.5"
   config_list_foreach "$section" "sub_headers" build_sub_headers
   case "$name" in ""|.*|-*|*[!A-Za-z0-9_.-]*) ax6_sub_abort=1; return 1 ;; esac
   SECRET_KEY=$(uci_get_age_secret_keys "$name")

   CONFIG_FILE="/etc/openclash/config/$name.yaml"
   CFG_FILE="$ax6_sub_dir/stage.yaml"

   if [ "$udp" == "true" ]; then
      udp="&udp=true"
   else
      udp=""
   fi

   if [ "$rule_provider" == "true" ]; then
      rule_provider="&expand=false&classic=true"
   else
      rule_provider=""
   fi

   if [ "$tfo" == "true" ]; then
      tfo="&tfo=true"
   else
      tfo=""
   fi

   if [ "$tls13" == "true" ]; then
      tls13="&tls13=true"
   else
      tls13=""
   fi

   if [ "$keyword_option" -eq 1 ]; then
      if [ ! -z "$keyword" ] || [ ! -z "$ex_keyword" ]; then
         config_list_foreach "$section" "keyword" server_key_match "keyword"
         config_list_foreach "$section" "ex_keyword" server_key_match "ex_keyword"
      fi

      if [ -n "$de_ex_keyword" ]; then
         for i in $de_ex_keyword;
         do
            if [ -z "$key_ex_match_param" ]; then
               key_ex_match_param="($i)"
            else
               key_ex_match_param="$key_ex_match_param|($i)"
            fi
         done
      fi
   fi

   if [ "$sub_convert" -eq 0 ]; then
      subscribe_url=$address
   elif [ "$sub_convert" -eq 1 ] && [ -n "$template" ]; then
      case "$convert_address" in https://*) ;; *) config_error; return 1 ;; esac
      while IFS= read -r line; do
         line=$(echo "$line" | tr -d '\r')
         subscribe_url=$([ -n "$subscribe_url" ] && echo "$subscribe_url|")$(urlencode "$line")
      done < <(echo "$address")
      if [ "$template" != "0" ]; then
         template_path=$(awk -F, -v t="$template" '$1==t {v=$3; n++} END{if(n!=1)exit 1; print v}' /usr/share/openclash/res/sub_ini.list) || { config_error; return 1; }
      else
         template_path=$custom_template_url
      fi
      if [ -n "$template_path" ]; then
         config_list_foreach "$section" "custom_params" convert_custom_param
         [ "$ax6_bad_option" = 0 ] || { config_error; return 1; }
         template_path_encode=$(urlencode "$template_path") || { config_error; return 1; }
         [ -n "$key_match_param" ] && key_match_param="$(urlencode "(?i)$key_match_param")"
         [ -n "$key_ex_match_param" ] && key_ex_match_param="$(urlencode "(?i)$key_ex_match_param")"
         subscribe_url_param="?target=clash&new_name=true&url=$subscribe_url&config=$template_path_encode&include=$key_match_param&exclude=$key_ex_match_param&emoji=$emoji&list=false&sort=$sort$udp&scv=$skip_cert_verify&append_type=$node_type&fdn=true$rule_provider$tfo$tls13$append_custom_params"
         c_address="$convert_address"
      else
         config_error; return 1
      fi
   else
      config_error; return 1
   fi

   LOG_OUT "Start Updating Config File【$name】..."

   if config_download && [ -s "$CFG_FILE" ]; then
      config_su_check
   else
      config_download_direct
   fi
}

#分别获取订阅信息进行处理
config_foreach sub_info_get "config_subscribe" "$1"

# the caller (luci) judges the update result by this exit code
exit "$exit_code"
} 889>&-
