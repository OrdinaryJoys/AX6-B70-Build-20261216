#!/bin/sh
. /lib/functions.sh
. /usr/share/openclash/openclash_ps.sh
. /usr/share/openclash/uci.sh

# AX6 history lock v1. The watchdog and stop may run concurrently.
ax6_history_fail() {
   logger -t openclash-history -p user.warn "$1" 2>/dev/null || :
   printf '%s\n' "openclash-history: $1" >&2
   exit 1
}

ax6_history_copy() {
   [ -f "$1" ] || return 0
   [ ! -d "$2" ] || ax6_history_fail "invalid backup destination"
   if [ -f "$2" ]; then
      cmp -s "$1" "$2"
      case $? in
         0) return 0 ;;
         1) ;;
         *) ax6_history_fail "backup comparison failed" ;;
      esac
   fi
   ax6_history_tmp=$(mktemp "$2.tmp.XXXXXX") || ax6_history_fail "cannot stage backup"
   if ! cp "$1" "$ax6_history_tmp" || ! mv -f "$ax6_history_tmp" "$2"; then
      rm -f "$ax6_history_tmp"
      ax6_history_fail "backup publication failed"
   fi
}

close_all_conection() {
   SECRET=$(uci_get_config "dashboard_password")
   lan_interface_name=$(uci_get_config "lan_interface_name" || echo "0")
   if [ "$lan_interface_name" = "0" ]; then
      LAN_IP=$(uci -q get network.lan.ipaddr |awk -F '/' '{print $1}' 2>/dev/null || ip address show $(uci -q -p /tmp/state get network.lan.ifname || uci -q -p /tmp/state get network.lan.device) | grep -w "inet"  2>/dev/null |grep -Eo 'inet [0-9\.]+' | awk '{print $2}' |head -1 || ip addr show 2>/dev/null | grep -w 'inet' | grep 'global' | grep 'brd' | grep -Eo 'inet [0-9\.]+' | awk '{print $2}' | head -n 1)
   else
      LAN_IP=$(ip address show $lan_interface_name | grep -w "inet"  2>/dev/null |grep -Eo 'inet [0-9\.]+' | awk '{print $2}' |head -1)
   fi
   PORT=$(uci_get_config "cn_port")
   curl -m 2 -H "Authorization: Bearer ${SECRET}" -H "Content-Type:application/json" -X DELETE http://127.0.0.1:"$PORT"/connections >/dev/null 2>&1
}

ax6_history_run() {
   # Keep the inode. Closing fd 6 releases the lock on every exit path.
   command -v flock >/dev/null 2>&1 || ax6_history_fail "missing flock"
   flock -n 6 || ax6_history_fail "history lock unavailable"
   if [ "${1:-}" = "close_all_conection" ]; then
      close_all_conection || ax6_history_fail "connection close failed"
      return 0
   fi

CONFIG_FILE=$(unify_ps_cfgname)
CONFIG_NAME=$(echo "$CONFIG_FILE" |awk -F '/' '{print $4}' 2>/dev/null)
small_flash_memory=$(uci_get_config "small_flash_memory")
HISTORY_PATH_OLD="/etc/openclash/history/${CONFIG_NAME%.*}"
HISTORY_PATH="/etc/openclash/history/${CONFIG_NAME%.*}.db"
core_version=$(uci_get_config "core_version" || echo 0)
CACHE_PATH_OLD="/etc/openclash/.cache"
. "/etc/openwrt_release"

if [ -z "$CONFIG_FILE" ] || [ ! -f "$CONFIG_FILE" ]; then
   CONFIG_FILE=$(uci_get_config "config_path")
   CONFIG_NAME=$(echo "$CONFIG_FILE" |awk -F '/' '{print $5}' 2>/dev/null)
   HISTORY_PATH_OLD="/etc/openclash/history/${CONFIG_NAME%.*}"
   HISTORY_PATH="/etc/openclash/history/${CONFIG_NAME%.*}.db"
fi

if [ -n "$(pidof clash)" ] && [ -f "$CONFIG_FILE" ]; then
   # Use the firmware architecture. Never probe or unlock a package database.
   case "$small_flash_memory:$core_version:$DISTRIB_ARCH" in
      1:*|*mips*)
      CACHE_PATH="/tmp/etc/openclash/cache.db"
      ax6_history_copy "$CACHE_PATH" "$HISTORY_PATH"
      ;;
   esac
   ax6_history_copy "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD"
fi

   return 0
}

ax6_history_run "$@" 6>>"/tmp/lock/openclash_history_get.lock" || ax6_history_fail "cannot open history lock"
