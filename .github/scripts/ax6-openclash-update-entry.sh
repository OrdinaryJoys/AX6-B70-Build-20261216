#!/bin/bash
# This file is owned by the plugin. Keep all state and execution outside
# the files which opkg replaces. Never fall back to an upstream installer.
set -eu
case ${1:-} in
   ''|plugin_update) ;;
   *) echo 'AX6: combined core upgrades need separate review' >&2; exit 64 ;;
esac
if (( $# > 2 )) || [[ -n ${2:-} && ${2:-} != 0 ]]; then
   echo 'AX6: direct versions and mirror overrides are not release channels' >&2
   exit 64
fi
exec /usr/libexec/ax6-openclash-transaction apply
