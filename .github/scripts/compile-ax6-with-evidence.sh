#!/usr/bin/env bash
# Compile in the caller's OpenWrt tree and preserve each attempt and tee failure.
set -euo pipefail

jobs=${1:?usage: bash compile-ax6-with-evidence.sh JOBS NEW_EVIDENCE_DIR [--once]}
output_dir=${2:?usage: bash compile-ax6-with-evidence.sh JOBS NEW_EVIDENCE_DIR [--once]}
mode=${3:-}
[[ $# -le 3 && ( -z "$mode" || "$mode" == --once ) ]] || { echo 'invalid compile mode' >&2; exit 2; }
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || { echo 'invalid compile job count' >&2; exit 2; }
test ! -e "$output_dir" && test ! -L "$output_dir" || {
    echo 'compile evidence directory must be new; preserve previous attempts' >&2
    exit 2
}
# A package-local makefile can otherwise replace the environment's epoch.
# Put it on the make command line for both attempts of a locked build.
epoch_args=()
if [[ "${AX6_SOURCE_DATE_EPOCH+x}" == x ]]; then
    [[ "$AX6_SOURCE_DATE_EPOCH" == 1798185258 && -f version.date && ! -L version.date ]] &&
        cmp -s version.date <(printf '%s\n' "$AX6_SOURCE_DATE_EPOCH") || {
            echo 'invalid compile epoch or version.date' >&2
            exit 2
        }
    epoch_args=("SOURCE_DATE_EPOCH=$AX6_SOURCE_DATE_EPOCH")
fi
mkdir -p "$output_dir"

MAKE_RC=0
TEE_RC=0
run_attempt() {
    local kind=$1 threads=$2
    local -a results
    printf '{"event":"begin","attempt":"%s","jobs":%s,"utc":"%s"}\n' \
        "$kind" "$threads" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$output_dir/attempts.jsonl"
    if make -j"$threads" ${epoch_args[@]+"${epoch_args[@]}"} V=s 2>&1 | tee "$output_dir/compile-$kind.log"; then
        results=("${PIPESTATUS[@]}")
    else
        results=("${PIPESTATUS[@]}")
    fi
    MAKE_RC=${results[0]}
    TEE_RC=${results[1]}
    printf '{"event":"end","attempt":"%s","make_rc":%s,"tee_rc":%s,"utc":"%s"}\n' \
        "$kind" "$MAKE_RC" "$TEE_RC" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$output_dir/attempts.jsonl"
    # Lost evidence is a hard failure, not a reason to retry compilation blindly.
    if [ "$TEE_RC" -ne 0 ]; then
        echo "compile evidence writer failed: $TEE_RC" >&2
        exit "$TEE_RC"
    fi
}

run_attempt parallel "$jobs"
parallel_rc=$MAKE_RC
if [ "$parallel_rc" -eq 0 ] || [ "$mode" = --once ]; then
    printf '{"event":"summary","parallel_rc":%s,"serial_rc":null,"overall_rc":%s}\n' \
        "$parallel_rc" "$parallel_rc" >> "$output_dir/attempts.jsonl"
    exit "$parallel_rc"
fi

echo "::warning::Parallel compilation exited $parallel_rc; preserving evidence and retrying serially once"
run_attempt serial 1
printf '{"event":"summary","parallel_rc":%s,"serial_rc":%s,"overall_rc":%s}\n' \
    "$parallel_rc" "$MAKE_RC" "$MAKE_RC" >> "$output_dir/attempts.jsonl"
exit "$MAKE_RC"
