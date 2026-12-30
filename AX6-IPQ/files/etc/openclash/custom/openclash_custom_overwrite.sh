#!/bin/sh
export LC_ALL=C.UTF-8
. /usr/share/openclash/log.sh
LOG_FILE=/tmp/openclash.log
[ "$#" -eq 1 ] && [ -s "$1" ] && [ ! -L "$1" ] || exit 1
# Never log user configuration or Ruby exception text.
ruby -ryaml -rYAML -I /usr/share/openclash -E UTF-8 /etc/openclash/custom/openclash_custom_overwrite.rb "$1" >/dev/null 2>&1 || {
  LOG_ERROR "AX6 custom configuration rejected"
  exit 1
}
LOG_TIP "AX6 custom configuration applied"
exit 0
