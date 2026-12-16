#!/bin/sh
. /usr/share/openclash/ruby.sh
. /usr/share/openclash/log.sh
. /lib/functions.sh
LOG_TIP "Start Running Custom Overwrite Scripts..."
LOGTIME=$(date "+%Y-%m-%d %H:%M:%S")
LOG_FILE="/tmp/openclash.log"
CONFIG_FILE="$1"
if [ -f /etc/openclash/custom/openclash_custom_overwrite.rb ]; then
  ruby -ryaml -rYAML -I /usr/share/openclash -E UTF-8 /etc/openclash/custom/openclash_custom_overwrite.rb "$CONFIG_FILE" 2>>"$LOG_FILE"
  LOG_TIP "Overwrite applied: V25+V26"
fi
exit 0
