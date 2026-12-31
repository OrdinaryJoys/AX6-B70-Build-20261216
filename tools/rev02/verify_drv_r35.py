#!/usr/bin/env python3
"""Full DRV r35 (030-033 + 055-059) and Clients r30 host verifier (REV-02 / R14.4).

Executes directly on the prepared OpenWrt qca-nss-drv r35 (486 files, zero .orig),
qca-nss-clients r30 (295 files, zero .orig), and linux-6.18.38/kernel/sysctl.c
without modifying frozen DRV29/DRV27/command-inputs contracts.
Host-only qualification: never approves target runtime, hardware, or release publication.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import candidate as r5  # noqa: E402
import verify_ssdk_r34 as ssdk_gate  # noqa: E402

DRV29_SCRIPT = ROOT / ".github/scripts/verify-nss-drv29.py"
KERNEL_SYSCTL_SHA256 = "ac9501697708f8921734125d507661487462a6dae3205bf3c2ab92d7df94dc53"

DRV_R35_TO_056 = (
    ("059-ipq807x-disable-core1-idle-freq-stats.patch", "drv-after-058"),
    ("058-wifili-peer-stats-actual-length.patch", "drv-after-057"),
    ("057-nss-status-contiguous-bound.patch", "drv-after-056"),
)
DRV_056_TO_29 = (
    ("056-nss-status-include-header-in-packet-length-check.patch", "drv-after-055"),
    ("055-wifili-send-actual-message-length.patch", "drv29-clean"),
)
DRV_29_TO_27 = (
    ("033-connection-table-host-transaction.patch", "drv-after-032"),
    ("032-ipq807x-private-pdata-rollback.patch", "drv-after-031"),
    ("031-coredump-empty-write-noop.patch", "drv-after-030"),
    ("030-hal-probe-allocate-local-dummy-first.patch", "driver27-clean"),
)
DRV_27_TO_25 = (
    ("029-root-producer-diagnostic-host-transaction.patch", "drv-after-028"),
    ("028-meminfo-cold-init-transaction.patch", "driver25-clean"),
)

require = ssdk_gate.require
sha = ssdk_gate.sha
load_mod = ssdk_gate.load_mod
save_json = ssdk_gate.save_json
clean_inventory = ssdk_gate.clean_inventory
copy_clean_code = ssdk_gate.copy_clean_code
reverse_patch = ssdk_gate.reverse_patch


def strip_orig(mapping: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in mapping.items() if k != "nss_init.c.orig"}


def run_056_status_length(source_root: Path, pre_056: Path, after_056: Path,
                          cc: str, out: Path) -> dict:
    """Run compiled C + ASan/UBSan 056 nss-status-total-length directly on prepared trees."""
    out.mkdir(parents=True)
    mod = load_mod("r14_status_len", source_root / "tests/nss-status-total-length/run.py")
    san_env = dict(
        os.environ,
        LC_ALL="C",
        ASAN_OPTIONS="detect_leaks=0:halt_on_error=1:abort_on_error=0:exitcode=97",
        UBSAN_OPTIONS="halt_on_error=1:abort_on_error=0:print_stacktrace=1:exitcode=98",
    )
    flags = [
        "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all",
    ]

    def load_subset(tree: Path) -> dict[str, bytes]:
        return {rel: (tree / rel).read_bytes() for rel in (*mod.FILES, "nss_conn_table.c")}

    baseline = load_subset(pre_056)
    candidate = load_subset(after_056)
    old = b"if (header.len > nbuf->len) {"
    new = b"if (nss_cmn_get_msg_len(&header) > nbuf->len) {"
    require(baseline["nss_core.c"].count(old) == 1, "056 pre-image anchor missing")
    expected = dict(baseline)
    expected["nss_core.c"] = baseline["nss_core.c"].replace(old, new)
    require(candidate == expected, "056 changed more than total-length check")

    def execute(label: str, files: dict[str, bytes], cases: tuple[str, ...],
                expected_fail: tuple[str, ...] = ()) -> None:
        unit = out / f"{label}.c"
        unit.write_text(mod.translation(files), encoding="utf-8")
        binary = out / f"{label}.host"
        comp = subprocess.run([cc, *flags, str(unit), "-o", str(binary)], capture_output=True, timeout=60)
        require(
            comp.returncode == 0 and not comp.stderr,
            f"056 compile {label} failed: {comp.stderr.decode(errors='replace')[-400:]}",
        )
        for case in cases:
            proc = subprocess.run([str(binary), case], capture_output=True, timeout=30, env=san_env)
            failed = case in expected_fail
            expected_line = ("RX_FAIL " + case + " dispatch-count") if failed else ("RX_PASS " + case)
            ok = (
                proc.returncode == (86 if failed else 0)
                and proc.stdout.decode(errors="replace").splitlines() == [expected_line]
                and not proc.stderr
            )
            require(
                ok,
                f"056 runtime mismatch {label}/{case}: rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
            )

    execute("baseline", baseline, mod.CASES, mod.WITNESSES)
    execute("candidate", candidate, mod.CASES)
    mutations = (
        ("payload-only", new, old, "short-one"),
        ("reject-equal", b"nss_cmn_get_msg_len(&header) > nbuf->len",
         b"nss_cmn_get_msg_len(&header) >= nbuf->len", "exact-linear"),
        ("subtract-header", b"nss_cmn_get_msg_len(&header) > nbuf->len",
         b"nss_cmn_get_msg_len(&header) > nbuf->len + sizeof(header)", "payload-only"),
        ("require-equal", b"nss_cmn_get_msg_len(&header) > nbuf->len",
         b"nss_cmn_get_msg_len(&header) != nbuf->len", "padded-linear"),
        ("require-linear-header", b"\tunsigned int contiguous;\n\tuint32_t nss_if;\n",
         b"\tunsigned int contiguous;\n\tuint32_t nss_if;\n\n\tif (skb_headlen(nbuf) < sizeof(header))\n\t\treturn;\n",
         "page-exact"),
    )
    for label, before, after, witness in mutations:
        mutated = dict(candidate)
        require(mutated["nss_core.c"].count(before) == 1, f"056 mutant anchor {label}")
        mutated["nss_core.c"] = mutated["nss_core.c"].replace(before, after)
        execute("mutation-" + label, mutated, (witness,), (witness,))

    summary = {
        "status": "PASS_056_STATUS_TOTAL_LENGTH_HOST_ONLY",
        "cases": len(mod.CASES),
        "baseline_witnesses": len(mod.WITNESSES),
        "mutations": len(mutations),
        "sanitized": True,
    }
    save_json(out / "RESULTS.json", summary)
    return summary


def verify_055_057_058_059_contracts(drv_clean: Path, drv29_clean: Path, out: Path) -> dict:
    """Verify exact r35 patches 055/057/058/059 source invariants + negative mutations."""
    out.mkdir(parents=True)
    wifili = (drv_clean / "nss_wifili.c").read_text(encoding="utf-8")
    core = (drv_clean / "nss_core.c").read_text(encoding="utf-8")
    hal_pvt = (drv_clean / "nss_hal/ipq807x/nss_hal_pvt.c").read_text(encoding="utf-8")

    # 055: actual wifili message length check & send (no sizeof(*msg))
    checks = {
        "055_wifili_bounds_guard": "if (nss_cmn_get_msg_len(ncm) > NSS_NBUF_PAYLOAD_SIZE)" in wifili,
        "055_wifili_actual_len_send": (
            "return nss_core_send_cmd(nss_ctx, msg, nss_cmn_get_msg_len(ncm),\n\t\t\t\t NSS_NBUF_PAYLOAD_SIZE);"
            in wifili
        ),
        "055_no_sizeof_msg_send": "nss_core_send_cmd(nss_ctx, msg, sizeof(*msg), NSS_NBUF_PAYLOAD_SIZE)" not in wifili,
        # 057: contiguous bound with exact narrow wifili peer-stats notify exemption
        "057_contiguous_guard": (
            "if (!(nss_if == NSS_WIFILI_INTERNAL_INTERFACE &&\n"
            "\t      header.type == NSS_WIFILI_PEER_STATS_MSG &&\n"
            "\t      header.response == NSS_CMN_RESPONSE_NOTIFY) &&\n"
            "\t    nss_cmn_get_msg_len(&header) > contiguous)" in core
        ),
        # 058: wifili peer-stats linearize + private buffer + avail bound
        "058_wifili_header_include": '#include "exports/nss_wifili_if.h"' in core,
        "058_skb_shared_reject": "if (skb_shared(nbuf))" in core,
        "058_skb_linearize_reject": "if (skb_is_nonlinear(nbuf) && skb_linearize(nbuf))" in core,
        "058_avail_min_bound": "avail = min_t(unsigned int, contiguous, nbuf->len);" in core,
        # 059: Core 1 idle freq stats disabled (0) while Core 0 preserves my_work->stats_enable
        "059_core1_stats_disabled_pre": (
            "nss_freq_change(&nss_top_main.nss[NSS_CORE_1], my_work->frequency, 0, 0);" in hal_pvt
        ),
        "059_core1_stats_disabled_post": (
            "nss_freq_change(&nss_top_main.nss[NSS_CORE_1], my_work->frequency, 0, 1);" in hal_pvt
        ),
        "059_core1_no_stats_enable": (
            "nss_freq_change(&nss_top_main.nss[NSS_CORE_1], my_work->frequency, my_work->stats_enable"
            not in hal_pvt
        ),
        "059_core0_preserves_stats": (
            "nss_freq_change(&nss_top_main.nss[NSS_CORE_0], my_work->frequency, my_work->stats_enable, 0);"
            in hal_pvt
            and "nss_freq_change(&nss_top_main.nss[NSS_CORE_0], my_work->frequency, my_work->stats_enable, 1);"
            in hal_pvt
        ),
    }
    for name, ok in checks.items():
        require(ok, f"r35 contract failed: {name}")

    # Confirm 055-059 left 030/031/033 production units byte-identical to drv29-clean
    unchanged_files = (
        "nss_conn_table.c",
        "nss_conn_table.h",
        "nss_ipv4.c",
        "nss_ipv6.c",
        "exports/nss_ipv4.h",
        "exports/nss_ipv6.h",
        "nss_hal/nss_hal.c",
        "nss_init.c",
    )
    for rel in unchanged_files:
        require(
            (drv_clean / rel).read_bytes() == (drv29_clean / rel).read_bytes(),
            f"055-059 unexpectedly modified {rel}",
        )

    summary = {
        "status": "PASS_055_057_058_059_CONTRACTS",
        "checks_passed": len(checks),
        "unchanged_030_033_units_verified": list(unchanged_files),
    }
    save_json(out / "RESULTS.json", summary)
    return summary


def run_cmd(label: str, argv: list[str], out: Path, timeout: int = 900) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    (out / f"{label}.stdout").write_text(proc.stdout, encoding="utf-8")
    (out / f"{label}.stderr").write_text(proc.stderr, encoding="utf-8")
    require(
        proc.returncode == 0,
        f"{label} failed rc={proc.returncode}: {(proc.stderr or proc.stdout)[-800:]}",
    )
    return proc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--drv27-source-root", type=Path, required=True)
    ap.add_argument("--driver", type=Path, required=True)
    ap.add_argument("--clients", type=Path, required=True)
    ap.add_argument("--kernel", type=Path, required=True)
    ap.add_argument("--cc", default="clang")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(argv)

    source_root = args.source_root.resolve()
    drv_dir = args.driver.resolve()
    clients_dir = args.clients.resolve()
    kernel_dir = args.kernel.resolve()
    output = args.output.resolve()
    for p in (source_root, drv_dir, clients_dir, kernel_dir, HERE, ROOT / ".github"):
        require(not output.is_relative_to(p), f"overlapping output directory: {output}")
    output.mkdir(parents=True, exist_ok=False)

    report: dict = {
        "status": "FAILED",
        "scope": "DRV_R35_030_033_055_059_AND_CLIENTS_R30_HOST_ONLY",
        "runtime_approved": False,
        "release_approved": False,
    }
    try:
        # 1. Admit R13/R14 prepared DRV r35 (486), Clients r30 (295), and Linux 6.18.38 sysctl.c
        c5 = json.loads(r5.checked(HERE / "candidate-r5.json", r5.PIN))
        drv_rows, drv_stamps = r5.prepared(drv_dir, c5["packages"]["qca-nss-drv"])
        cli_rows, cli_stamps = r5.prepared(clients_dir, c5["packages"]["qca-nss-clients"])
        require(len(drv_rows) == 486 and len(cli_rows) == 295, "unexpected DRV/clients file counts")
        sysctl = kernel_dir / "kernel/sysctl.c"
        require(sysctl.is_file() and not sysctl.is_symlink(), "missing linux-6.18.38/kernel/sysctl.c")
        sysctl_bytes = sysctl.read_bytes()
        require(sha(sysctl_bytes) == KERNEL_SYSCTL_SHA256, "linux-6.18.38/kernel/sysctl.c SHA256 drift")

        drv_clean = output / "drv35-clean"
        drv_before = copy_clean_code(drv_dir, drv_clean)
        cli_before, _ = clean_inventory(clients_dir)

        # 2. Exact zero-fuzz reverse chain r35 -> after-056 -> drv29 -> after-032/031/030 -> drv27 -> drv25
        drv_patches = source_root / "package/qca-nss/qca-nss-drv/patches"
        cur = drv_clean
        derived: dict[str, dict[str, str]] = {}
        for chain in (DRV_R35_TO_056, DRV_056_TO_29, DRV_29_TO_27, DRV_27_TO_25):
            for patch_name, label in chain:
                nxt = output / label
                derived[label] = reverse_patch(cur, nxt, drv_patches / patch_name, output / f"reverse-{label}.log")
                cur = nxt

        drv29_mod = load_mod("r14_frozen_drv29", DRV29_SCRIPT)
        prof29 = drv29_mod.configuration()
        old27 = drv29_mod.frozen.configuration()
        trees29, _ = drv29_mod.expectations(prof29, old27)

        for label, frozen_key in (
            ("drv29-clean", 29),
            ("drv-after-032", 32),
            ("drv-after-031", 31),
            ("drv-after-030", 30),
            ("driver27-clean", 27),
        ):
            expected_clean = strip_orig(trees29[frozen_key])
            require(
                derived[label] == expected_clean,
                f"reverse-derived {label} ({len(derived[label])} files) differs from frozen DRV29[{frozen_key}] clean tree ({len(expected_clean)} files)",
            )
        require(
            derived["driver25-clean"] == old27["prefix25_code_files"],
            f"reverse-derived driver25-clean ({len(derived['driver25-clean'])}) differs from frozen DRV25 ({len(old27['prefix25_code_files'])})",
        )
        report["reverse_derivation"] = {
            "drv_r35_files": len(drv_before),
            "drv29_clean_files": len(derived["drv29-clean"]),
            "driver27_clean_files": len(derived["driver27-clean"]),
            "driver25_clean_files": len(derived["driver25-clean"]),
            "clients_r30_files": len(cli_before),
            "legacy_orig_excluded": "nss_init.c.orig",
            "drv_stamps": drv_stamps,
            "clients_stamps": cli_stamps,
            "kernel_sysctl_sha256": KERNEL_SYSCTL_SHA256,
        }

        # 3. Current r35 055-059 verification
        report["drv_056_status_length"] = run_056_status_length(
            source_root, output / "drv-after-055", output / "drv-after-056",
            args.cc, output / "drv-056-status-length",
        )
        report["drv_055_057_058_059"] = verify_055_057_058_059_contracts(
            drv_clean, output / "drv29-clean", output / "drv-055-059-contracts",
        )

        # 4. All four 030-033 host C + ASan/UBSan suites directly against real Linux 6.18.38 sysctl.c
        conn_proc = run_cmd(
            "conn-033",
            [
                sys.executable, "-B", str(source_root / "tests/nss-conn-transaction/run.py"),
                "--source", str(output / "drv29-clean"),
                "--cc", args.cc,
                "--sanitize",
            ],
            output,
        )
        require(
            "PASS transaction_cases=36 transaction_controls=25 integration_cases=11 integration_controls=13"
            in conn_proc.stdout,
            f"033 conn-transaction missing exact PASS summary: {conn_proc.stdout[-300:]}",
        )
        report["suite_033_conn_transaction"] = {
            "status": "PASS",
            "transaction_cases": 36,
            "transaction_controls": 25,
            "integration_cases": 11,
            "integration_controls": 13,
            "sanitized": True,
        }

        probe_out = output / "probe-030"
        run_cmd(
            "probe-030",
            [
                sys.executable, "-B", str(source_root / "tests/nss-probe-allocation/run.py"),
                "--baseline", str(output / "driver27-clean"),
                "--candidate", str(drv_clean),
                "--output", str(probe_out),
                "--cc", args.cc,
                "--sanitizers", "address,undefined",
            ],
            output,
        )
        probe_res = json.loads((probe_out / "results.json").read_text(encoding="utf-8"))
        require(probe_res.get("status") == "PASS", f"030 probe-allocation status={probe_res.get('status')}")
        report["suite_030_probe_allocation"] = {
            "status": probe_res["status"],
            "candidate_cases": probe_res.get("candidate_cases"),
            "runtime_negatives": probe_res.get("runtime_negatives"),
        }

        coredump_out = output / "coredump-031"
        run_cmd(
            "coredump-031",
            [
                sys.executable, "-B", str(source_root / "tests/nss-coredump-control/run.py"),
                "--baseline", str(output / "driver27-clean"),
                "--candidate", str(drv_clean),
                "--kernel", str(kernel_dir),
                "--cc", args.cc,
                "--output", str(coredump_out),
            ],
            output,
        )
        cd_res = json.loads((coredump_out / "results.json").read_text(encoding="utf-8"))
        require(cd_res.get("status") == "PASS", f"031 coredump-control status={cd_res.get('status')}")
        report["suite_031_coredump_control"] = {
            "status": cd_res["status"],
            "executions": len(cd_res.get("executions", [])),
        }

        pdata_out = output / "pdata-032"
        run_cmd(
            "pdata-032",
            [
                sys.executable, "-B", str(source_root / "tests/nss-pdata-ownership/run.py"),
                "--source", str(drv_clean),
                "--baseline", str(output / "drv-after-031"),
                "--output", str(pdata_out),
                "--cc", args.cc,
                "--sanitize",
            ],
            output,
        )
        pd_res = json.loads((pdata_out / "RESULTS.json").read_text(encoding="utf-8"))
        require(pd_res.get("status") == "PASS", f"032 pdata-ownership status={pd_res.get('status')}")
        report["suite_032_pdata_ownership"] = {
            "status": pd_res["status"],
            "positive_count": pd_res.get("positive_count"),
            "precise_negative_count": pd_res.get("precise_negative_count"),
        }

        # 5. Negative control: frozen verify-nss-drv29.py --check-lock must reject active r35 lock
        neg_proc = subprocess.run(
            [sys.executable, "-B", str(DRV29_SCRIPT), "--check-lock"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        require(neg_proc.returncode != 0, "frozen verify-nss-drv29.py unexpectedly accepted r35 lock")
        report["negative_control_r35_rejected_by_drv29"] = True

        # 6. End-of-run drift verification
        require(clean_inventory(drv_dir)[0] == drv_before, "prepared DRV drifted during run")
        require(clean_inventory(clients_dir)[0] == cli_before, "prepared clients drifted during run")
        require(sysctl.read_bytes() == sysctl_bytes, "linux sysctl.c drifted during run")
        report["status"] = "PASS_DRV_R35_030_033_055_059_HOST_ONLY"
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        save_json(output / "RESULTS.json", report)
        print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
