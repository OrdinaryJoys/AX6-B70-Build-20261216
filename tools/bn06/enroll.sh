#!/bin/sh
# Invoked by preinit and askconsole only. No password passes through the shell.
umask 077
pending=/etc/.ax6-enrollment-pending
ready=/dev/.ax6-enrolled

persistent() {
    # Never consume or remove an unverified restore archive. In a restricted
    # boot S95done cannot clean it up, so the next boot could replay it.
    for f in /sysupgrade.tgz /tmp/sysupgrade.tar; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
    done
    awk '
        $2=="/overlay" {data++; if ($3=="ubifs" && $4~/^rw(,|$)/) ok++}
        $2=="/" {root++; if ($3=="overlay" && $4~/^rw(,|$)/ &&
            $4~/(^|,)upperdir=\/overlay\/upper(,|$)/) upper++}
        END {exit !(data==1 && ok==1 && root==1 && upper==1)}
    ' /proc/mounts
}

current_boot() {
    read -r boot < /proc/sys/kernel/random/boot_id || return 1
    [ "${#boot}" -eq 36 ] || return 1
    case "$boot" in *[!a-f0-9-]*) return 1 ;; esac
}

admitted() {
    [ ! -e "$pending" ] && [ ! -L "$pending" ] &&
    [ -f "$ready" ] && [ ! -L "$ready" ] &&
    read -r registered_boot < "$ready" && [ "$registered_boot" = "$boot" ]
}

# Check only fixed local paths. No optional package dependency during boot.
metadata() (
    set -f
    item=$1
    class=$2
    [ -f "$item" ] && [ ! -L "$item" ] || exit 1
    row=$(/bin/busybox ls -ldn "$item") || exit 1
    set -- $row
    [ "$2:$3:$4" = 1:0:0 ] && [ "$5" -gt 0 ] && [ "$5" -le 1048576 ] || exit 1
    case "$class:$1" in
        private:-rw-------|private:-r--------|public:-rw-r--r--|public:-r--r--r--|public:-rw-------|public:-r--------) ;;
        *) exit 1 ;;
    esac
)

account() {
    metadata /etc/passwd public && metadata /etc/shadow private || return 1
    if [ -e /etc/shadow- ] || [ -L /etc/shadow- ]; then
        metadata /etc/shadow- private || return 1
    fi
    [ ! -e /etc/shadow+ ] && [ ! -L /etc/shadow+ ] || return 1
    # Accept the two reviewed salted formats. Never output the field.
    awk -F: '
      FILENAME == ARGV[1] {
        if (NF!=7 || $1=="" || $3!~/^[0-9]+$/ || $4!~/^[0-9]+$/) invalid=1
        if ($1=="root" && $2=="x" && ("x"$3)=="x0" && ("x"$4)=="x0") users++
        if ($3~/^0+$/) admins++
        if ($1=="root") roots++
        next
      }
      $1=="root" {
        entries++
        if (NF!=9) next
        if ($2=="") { kind="empty"; next }
        n=split($2, a, /[$]/)
        if (n==4 && a[1]=="" && (a[2]=="5" || a[2]=="6") &&
            length(a[3])>=8 && length(a[3])<=16 && a[3]~/^[.\/A-Za-z0-9]+$/ &&
            a[4]~/^[.\/A-Za-z0-9]+$/ && length(a[4])==(a[2]=="5" ? 43 : 86))
            kind="registered"
      }
      END {
        if (invalid || roots!=1 || admins!=1 || users!=1 || entries!=1 || !kind) exit 1
        print kind
      }' /etc/passwd /etc/shadow
}

physical() {
    [ -t 0 ] && [ -t 1 ] && [ -t 2 ] || return 1
    tty=$(readlink /proc/self/fd/0) || return 1
    [ "$tty" = /dev/console ] && return 0
    read -r active < /sys/class/tty/console/active || return 1
    for port in $active; do
        [ "$tty" != "/dev/$port" ] || return 0
    done
    return 1
}

# A status observation never authorizes rotation, enrollment or login.
local_terminal() {
    physical && [ "$(readlink /proc/self/fd/1)" = "$tty" ] &&
        [ "$(readlink /proc/self/fd/2)" = "$tty" ] || return 1
    case "$tty" in /dev/console|/dev/tty*) return 0 ;; *) return 1 ;; esac
}

case "$1" in
    credential-check)
        [ "$#" -eq 1 ] || exit 64
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
        local_terminal || exit 1
        exec 2>/dev/null
        if current_boot && persistent && admitted &&
           metadata "$ready" private &&
           printf '%s\n' "$boot" | /bin/busybox cmp -s - "$ready" &&
           /usr/sbin/ax6-guard secrets </dev/null >/dev/null &&
           [ "$(account)" = registered ] && admitted; then
            printf '%s\n' LOCAL_RECORD_OK
        else
            printf '%s\n' CREDENTIAL_HOLD
            exit 1
        fi
        ;;
    admit)
        rm -f "$ready" || exit 1
        current_boot && persistent &&
        [ ! -e "$pending" ] && [ ! -L "$pending" ] &&
        [ "$(account)" = registered ] && printf '%s\n' "$boot" > "$ready"
        ;;
    console)
        physical || exit 1
        current_boot && persistent || {
            echo "Storage or restore incomplete. Inspect in physical failsafe."
            exit 1
        }
        if admitted && [ "$(account)" = registered ]; then
            exec /bin/login
        fi
        kind=$(account) || {
            echo "Account locked or unsupported. Use physical failsafe for inspection."
            exit 1
        }
        [ ! -L "$pending" ] || exit 1
        if [ "$kind" = registered ] && [ ! -d "$pending" ]; then
            echo "Reboot locally to finish enrollment, or enter physical failsafe."
            exit 1
        fi
        echo "Offline enrollment. Type ENROLL to choose a unique root password."
        read -r answer && [ "$answer" = ENROLL ] || exit 1
        [ -d "$pending" ] || mkdir "$pending" || exit 1
        sync || exit 1
        persistent && /bin/passwd root || exit 1
        [ "$(account)" = registered ] && sync && rmdir "$pending" && sync || exit 1
        echo "Enrollment saved. Reboot locally to start services."
        ;;
    *) exit 64 ;;
esac
