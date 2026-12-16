#!/bin/sh
set -eu
# FIX-02 gate: Cortex-A53 erratum 843419 and the B66 HZ decision.
# Usage: test-ax6-a53-erratum.sh <kernel.config> [.vmlinux.cmd]
# The .vmlinux.cmd check is optional; pass it after a real kernel build.
config=${1:?usage: $0 <kernel.config> [.vmlinux.cmd]}
vmlinux_cmd=${2:-}

[ -r "$config" ] || { echo "missing kernel config: $config" >&2; exit 2; }

grep -qx 'CONFIG_ARM64_ERRATUM_843419=y' "$config" || {
    echo "FAIL: CONFIG_ARM64_ERRATUM_843419 is not enabled" >&2
    exit 1
}
grep -qx 'CONFIG_HZ=100' "$config" || {
    echo "FAIL: B66 HZ decision is CONFIG_HZ=100" >&2
    exit 1
}

if [ -n "$vmlinux_cmd" ]; then
    [ -r "$vmlinux_cmd" ] || { echo "missing vmlinux command file: $vmlinux_cmd" >&2; exit 2; }
    grep -q -- '--fix-cortex-a53-843419' "$vmlinux_cmd" || {
        echo "FAIL: vmlinux link command does not contain --fix-cortex-a53-843419" >&2
        exit 1
    }
    echo "PASS: ARM64_ERRATUM_843419=y, HZ=100, vmlinux link flag present"
else
    echo "PASS: ARM64_ERRATUM_843419=y, HZ=100 (link command not supplied)"
fi
