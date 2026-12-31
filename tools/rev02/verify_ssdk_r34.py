#!/usr/bin/env python3
"""Full SSDK r34 / DP r11 host verification + reverse-derived frozen SSDK41 campaign (REV-02 / R14.3).

Runs directly on the prepared OpenWrt build_dir trees without requiring external
vendor git clones, while invoking the unmodified frozen verify-ssdk-platform-resource.py
on the exact zero-fuzz reverse-derived SSDK41 (692 files) and DP10 (80 files) prefixes.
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
import check as rev02_check  # noqa: E402

SSDK41_SCRIPT = ROOT / ".github/scripts/verify-ssdk-platform-resource.py"
MDIO_CONTRACT = ROOT / ".github/ax6-mdio-lifecycle-contract.json"
SSDK_REV_PATCHES = (
    ("056-ssdk-mib-refuse-empty-physical-port-range.patch", "ssdk-after-055"),
    ("055-ssdk-mib-start-physical-port.patch", "ssdk-after-054"),
    ("054-ssdk-root-init-retention.patch", "prefix-ssdk41"),
)
DP_REV_PATCHES = (
    ("020-ipq807x-start-all-tx-queues-after-open.patch", "prefix-dp10"),
)
META_RE = re.compile(r"^\.prepared_[0-9a-f]{32}_[0-9a-f]{32}(?:_check)?$")


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def clean_inventory(tree: Path) -> tuple[dict[str, str], list[str]]:
    """Return ({relpath: sha256}, metadata_names) rejecting symlinks and .orig files."""
    files: dict[str, str] = {}
    meta: list[str] = []
    for p in sorted(tree.rglob("*")):
        require(not p.is_symlink(), f"symlink in prepared tree: {p}")
        if p.is_dir():
            continue
        require(p.is_file(), f"nonregular entry in prepared tree: {p}")
        rel = p.relative_to(tree).as_posix()
        if "/" not in rel and (rel == "version.date" or META_RE.fullmatch(rel)):
            meta.append(rel)
            continue
        require(not rel.endswith((".orig", ".rej")), f"patch residue in tree: {rel}")
        files[rel] = sha(p.read_bytes())
    return files, sorted(meta)


def copy_clean_code(src: Path, dst: Path) -> dict[str, str]:
    """Copy only code files (no OpenWrt .prepared_* / version.date metadata)."""
    require(not dst.exists(), f"destination already exists: {dst}")
    dst.mkdir(parents=True)
    code, _ = clean_inventory(src)
    for rel in sorted(code):
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, target)
    return code


def reverse_patch(src: Path, dst: Path, patch_file: Path, log_path: Path) -> dict[str, str]:
    """Reverse-apply one patch strictly with --fuzz=0 --verbose --remove-empty-files."""
    require(patch_file.is_file() and not patch_file.is_symlink(), f"missing patch {patch_file}")
    copy_clean_code(src, dst)
    raw = patch_file.read_bytes()
    proc = subprocess.run(
        [
            "patch", "-p1", "-R", "--batch", "--fuzz=0", "--verbose",
            "--remove-empty-files", "-V", "none", "-i", str(patch_file.resolve()),
        ],
        cwd=dst,
        capture_output=True,
        timeout=60,
    )
    out_bytes = proc.stdout + proc.stderr
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_bytes(out_bytes)
    require(proc.returncode == 0 and not proc.stderr, f"reverse patch failed ({patch_file.name}): {out_bytes.decode(errors='replace')}")
    diagnostics = b"\n".join(line for line in proc.stdout.splitlines() if not line.startswith(b"|"))
    hunks = re.findall(rb"Hunk #[0-9]+ succeeded at [0-9]+[^\n]*", diagnostics)
    expected_hunks = len(re.findall(rb"^@@ -", raw, re.M))
    require(
        not re.search(rb"offset|fuzz|failed|reject|malformed|skipping|ignoring", diagnostics, re.I)
        and len(hunks) == expected_hunks
        and all(re.fullmatch(rb"Hunk #[0-9]+ succeeded at [0-9]+\.", h) for h in hunks),
        f"reverse patch had fuzz/offset ({patch_file.name}): {diagnostics.decode(errors='replace')[-500:]}",
    )
    code, meta = clean_inventory(dst)
    require(not meta, f"unexpected metadata after reverse: {meta}")
    return code


def run_054_retention(source_root: Path, ssdk_clean: Path, ssdk_after_054: Path,
                      prefix_ssdk41: Path, cc: str, out: Path) -> dict:
    """Compile and execute actual 054 SSDK root-init retention model directly from prepared r34."""
    out.mkdir(parents=True)
    require(
        (ssdk_clean / "src/init/ssdk_init.c").read_bytes()
        == (ssdk_after_054 / "src/init/ssdk_init.c").read_bytes(),
        "055/056 unexpectedly altered src/init/ssdk_init.c",
    )
    ret_source = load_mod("r14_ret_source", source_root / "tests/ssdk-root-init-retention/source.py")
    ret_runner = load_mod("r14_ret_runner", source_root / "tests/test-ssdk-root-init-retention.py")

    gates = ret_source.gates(ssdk_after_054, prefix_ssdk41)
    require(
        isinstance(gates.get("failed_gates"), dict) and gates["failed_gates"].get("status") == "PASS",
        f"054 static gates failed: {gates}",
    )
    gate_controls = ret_source.gate_controls(ssdk_after_054, prefix_ssdk41)
    require(
        len(gate_controls) > 0 and all(row.get("status") == "PASS" for row in gate_controls),
        f"054 gate controls failed: {gate_controls}",
    )

    host = ret_source.host_sources(ssdk_clean)
    build = out / "build"
    build.mkdir()
    (build / "sdk.h").write_text(host["sdk.h"], encoding="utf-8")
    (build / "cases.h").write_text(host["cases.h"], encoding="utf-8")
    fixture_src = source_root / "tests/ssdk-root-init-retention/fixture.c"

    base_flags = [
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-function", "-Wno-unused-parameter",
        "-DHPPE", "-DIN_NETLINK", "-I" + str(build),
    ]
    san_flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
    san_env = dict(
        os.environ,
        LC_ALL="C",
        ASAN_OPTIONS="detect_leaks=0:halt_on_error=1:abort_on_error=0:exitcode=97",
        UBSAN_OPTIONS="halt_on_error=1:abort_on_error=0:print_stacktrace=1:exitcode=98",
    )
    case_index = {row["name"]: idx for idx, row in enumerate(ret_source.CASES)}

    def compile_one(stem: str, actual_text: str, extra_flags: list[str]) -> Path:
        unit = build / stem
        unit.mkdir()
        shutil.copyfile(fixture_src, unit / "fixture.c")
        shutil.copyfile(build / "sdk.h", unit / "sdk.h")
        shutil.copyfile(build / "cases.h", unit / "cases.h")
        (unit / "actual.c").write_text(actual_text, encoding="utf-8")
        binary = unit / "fixture.bin"
        proc = subprocess.run(
            [cc, *base_flags, *extra_flags, str(unit / "fixture.c"), "-o", str(binary)],
            capture_output=True,
            timeout=120,
        )
        require(
            proc.returncode == 0 and not proc.stdout and not proc.stderr,
            f"054 compile {stem} failed: {proc.stderr.decode(errors='replace')[-500:]}",
        )
        return binary

    # Compile & run all positives under ASan+UBSan
    san_bin = compile_one("actual-sanitized", host["actual.c"], san_flags)
    positives = []
    for row in ret_source.CASES:
        idx = case_index[row["name"]]
        proc = subprocess.run([str(san_bin), str(idx)], capture_output=True, timeout=60, env=san_env)
        require(proc.returncode == 0, f"054 positive {row['name']} rc={proc.returncode} err={proc.stderr.decode(errors='replace')[-300:]}")
        require(b"AddressSanitizer" not in proc.stderr and b"runtime error" not in proc.stderr, f"054 sanitizer noise: {row['name']}")
        marker = ret_source.OUTCOME_MARKERS.get(row["expect_outcome"])
        if marker:
            require(marker.encode() in proc.stdout, f"054 missing marker {marker} in {row['name']}")
        positives.append(row["name"])

    # Compile & run every negative mutant (exact exit 86 + ROOT_ASSERT:<marker>)
    negatives = []
    for name, case, marker, replacements in ret_runner.MUTANTS:
        mutated = host["actual.c"]
        for old, new in replacements:
            require(mutated.count(old) == 1, f"054 mutant anchor {name}")
            mutated = mutated.replace(old, new, 1)
        m_bin = compile_one("mutant-" + name, mutated, [])
        proc = subprocess.run([str(m_bin), str(case_index[case])], capture_output=True, timeout=60)
        expected = ("ROOT_ASSERT:" + marker + "\n").encode()
        require(
            proc.returncode == 86 and proc.stdout == b"" and proc.stderr == expected,
            f"054 mutant {name} rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}",
        )
        negatives.append({"name": name, "case": case, "marker": marker})

    summary = {
        "status": "PASS_054_ROOT_INIT_RETENTION_HOST_ONLY",
        "positive_count": len(positives),
        "negative_count": len(negatives),
        "gate_controls": len(gate_controls),
        "sanitized": True,
    }
    save_json(out / "RESULTS.json", summary)
    return summary


def run_055_056_mib(source_root: Path, ssdk_clean: Path, ssdk_after_055: Path,
                    ssdk_after_054: Path, cc: str, out: Path) -> dict:
    """Compile & run actual 055/056 MIB physical-port host model with ASan+UBSan."""
    out.mkdir(parents=True)
    mib = load_mod("r14_mib_ports", source_root / "tests/test-ssdk-mib-physical-ports.py")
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

    def load_files(tree: Path) -> dict[str, str]:
        return {rel: (tree / rel).read_text(encoding="utf-8") for rel in mib.FILES}

    s_pre055 = load_files(ssdk_after_054)
    s_055 = load_files(ssdk_after_055)
    s_056 = load_files(ssdk_clean)

    def build(label: str, files: dict[str, str], ref_text: str) -> Path:
        c_path = out / f"{label}.c"
        c_path.write_text(mib.unit(files, ref_text), encoding="utf-8")
        bin_path = out / f"{label}.host"
        proc = subprocess.run([cc, *flags, str(c_path), "-o", str(bin_path)], capture_output=True, timeout=60)
        require(proc.returncode == 0 and not proc.stderr, f"055/056 compile {label}: {proc.stderr.decode(errors='replace')}")
        return bin_path

    def run_case(binary: Path, name: str, defect: str | None = None) -> str:
        proc = subprocess.run([str(binary), name], capture_output=True, timeout=30, env=san_env)
        log = proc.stdout.decode(errors="replace") + proc.stderr.decode(errors="replace")
        require("AddressSanitizer" not in log and "runtime error:" not in log, f"055/056 sanitizer hit {binary.name}/{name}: {log}")
        expected = f"FAIL {name} {defect}" if defect else f"PASS {name}"
        lines = log.splitlines()
        ok = (proc.returncode == 0 if defect is None else proc.returncode != 0) and bool(lines) and lines[-1] == expected
        require(ok, f"055/056 mismatch {binary.name}/{name}: rc={proc.returncode} expected={expected!r} got={lines[-1:]!r}")
        return log

    # 1. pre-055 must demonstrably poll CPU port 0 first
    log_pre = run_case(build("pre055", s_pre055, s_pre055[mib.REF]), "cycles", "event-port")
    require("IO dev=0 port=0 op=RX" in log_pre, "pre-055 missing CPU port 0 IO witness")

    # 2. 055 (B12) passes 5 normal cases, fails empty-0 / empty-1
    b_055 = build("after055", s_055, s_055[mib.REF])
    for name in mib.CASES:
        run_case(b_055, name, "empty-worker-issued-io" if name.startswith("empty-") else None)

    # 3. 056 (r34) passes ALL 8 cases including empty-0, empty-1, ports-2
    b_056 = build("r34", s_056, s_056[mib.REF])
    for name in (*mib.CASES, "ports-2"):
        run_case(b_056, name)

    # 4. Guard-stripped negative restores 055 byte-for-byte and re-triggers empty-0/empty-1
    guard_str = mib.GUARD.decode("utf-8")
    require(s_056[mib.REF].count(guard_str) == 1, "056 guard not unique")
    stripped = s_056[mib.REF].replace(guard_str, "")
    require(stripped == s_055[mib.REF], "removing 056 guard did not restore 055 byte-for-byte")
    b_noguard = build("r34-no-empty-guard", s_056, stripped)
    for name in ("empty-0", "empty-1"):
        run_case(b_noguard, name, "empty-worker-issued-io")

    # 5. All 7 source mutants on r34
    mutants = (
        ("wrap-zero", mib.REF, "priv->mib_loop_cnt = 2 * SSDK_PHYSICAL_PORT1;\n\t}",
         "priv->mib_loop_cnt = 0;\n\t}", "cycles", "cursor"),
        ("swap-rx", mib.REF, "ret = _qca_ar8327_sw_capture_port_rx_counter(priv->device_id",
         "ret = _qca_ar8327_sw_capture_port_tx_counter(priv->device_id", "cycles", "event-direction"),
        ("reset-skip-last", mib.REF, "i < dev->ports; i++", "i+1 < dev->ports; i++", "resets", "reset-all-count"),
        ("reset-permit-cpu", mib.REF, "val->port_vlan < SSDK_PHYSICAL_PORT1", "val->port_vlan < 0",
         "resets", "single-result"),
        ("drop-tx-value", mib.FAL, ".TxBroad += mib_Info->TxBroad;", ".TxBroad += 0;", "cycles", "publish-tx"),
        ("false-recovery", mib.FAL, "if (g_mibcounter_invalid[dev_id][port_index])",
         "if (0 && g_mibcounter_invalid[dev_id][port_index])", "rx-error", "invalid-fal"),
        ("hide-flush-error", mib.REF, "ret = -EIO;", "ret = 0;", "resets", "reset-all-status"),
    )
    for label, path, before, after, name, defect in mutants:
        changed = dict(s_056)
        require(changed[path].count(before) == 1, f"055/056 ambiguous mutation {label}")
        if label == "swap-rx":
            require(changed[path].count(after) == 1, "055/056 ambiguous TX site")
            changed[path] = changed[path].replace(after, "MUTANT_SWAP")
        changed[path] = changed[path].replace(before, after)
        if label == "swap-rx":
            changed[path] = changed[path].replace("MUTANT_SWAP", before)
        run_case(build("mutant-" + label, changed, changed[mib.REF]), name, defect)

    summary = {
        "status": "PASS_055_056_MIB_PHYSICAL_PORTS_HOST_ONLY",
        "r34_positive_cases": len(mib.CASES) + 1,
        "mutants_detected": len(mutants) + 1,
        "sanitized": True,
    }
    save_json(out / "RESULTS.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--platform41-source-root", type=Path, required=True)
    ap.add_argument("--accepted40-source-root", type=Path, required=True)
    ap.add_argument("--accepted39-source-root", type=Path, required=True)
    ap.add_argument("--baseline-source-root", type=Path, required=True)
    ap.add_argument("--legacy-source-root", type=Path, required=True)
    ap.add_argument("--dp", type=Path, required=True)
    ap.add_argument("--ssdk", type=Path, required=True)
    ap.add_argument("--cc", default="cc")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args(argv)

    source_root = args.source_root.resolve()
    dp_dir = args.dp.resolve()
    ssdk_dir = args.ssdk.resolve()
    output = args.output.resolve()
    for p in (source_root, dp_dir, ssdk_dir, HERE, ROOT / ".github"):
        require(not output.is_relative_to(p), f"overlapping output directory: {output}")
    output.mkdir(parents=True, exist_ok=False)

    report: dict = {
        "status": "FAILED",
        "scope": "SSDK_R34_DP_R11_AND_FROZEN_SSDK41_40_39_38_LEGACY_HOST_ONLY",
        "runtime_approved": False,
        "release_approved": False,
    }
    try:
        # 1. Admit R13/R14 prepared trees against immutable candidate-r5.json
        c5 = json.loads(r5.checked(HERE / "candidate-r5.json", r5.PIN))
        ssdk_pkg = c5["packages"]["qca-ssdk"]
        dp_pkg = c5["packages"]["qca-nss-dp"]
        ssdk_rows, ssdk_stamps = r5.prepared(ssdk_dir, ssdk_pkg)
        dp_rows, dp_stamps = r5.prepared(dp_dir, dp_pkg)
        require(len(ssdk_rows) == 692 and len(dp_rows) == 80, "unexpected SSDK/DP file count")

        ssdk_clean = output / "ssdk-clean"
        dp_clean = output / "dp-clean"
        ssdk_before = copy_clean_code(ssdk_dir, ssdk_clean)
        dp_before = copy_clean_code(dp_dir, dp_clean)

        # 2. Exact zero-fuzz reverse chain -> SSDK41 (692) & DP10 (80)
        ssdk_patches = source_root / "package/qca-nss/qca-ssdk/patches"
        dp_patches = source_root / "package/qca-nss/qca-nss-dp/patches"
        cur = ssdk_clean
        derived_ssdk = {}
        for patch_name, label in SSDK_REV_PATCHES:
            nxt = output / label
            derived_ssdk[label] = reverse_patch(cur, nxt, ssdk_patches / patch_name, output / f"reverse-{label}.log")
            cur = nxt
        prefix_ssdk41 = output / "prefix-ssdk41"

        cur = dp_clean
        derived_dp = {}
        for patch_name, label in DP_REV_PATCHES:
            nxt = output / label
            derived_dp[label] = reverse_patch(cur, nxt, dp_patches / patch_name, output / f"reverse-{label}.log")
            cur = nxt
        prefix_dp10 = output / "prefix-dp10"

        ssdk41_mod = load_mod("r14_frozen_ssdk41", SSDK41_SCRIPT)
        ssdk41_cfg = ssdk41_mod.configuration()
        mdio_cfg = json.loads(MDIO_CONTRACT.read_text(encoding="utf-8"))
        require(
            derived_ssdk["prefix-ssdk41"] == ssdk41_cfg["prepared_files"],
            "reverse-derived prefix-ssdk41 does not match frozen SSDK41 692-file inventory",
        )
        require(
            derived_dp["prefix-dp10"] == mdio_cfg["dp"]["prepared_files"],
            "reverse-derived prefix-dp10 does not match frozen MDIO DP10 80-file inventory",
        )
        report["reverse_derivation"] = {
            "ssdk_r34_files": len(ssdk_before),
            "ssdk41_prefix_files": len(derived_ssdk["prefix-ssdk41"]),
            "dp_r11_files": len(dp_before),
            "dp10_prefix_files": len(derived_dp["prefix-dp10"]),
            "ssdk_stamps": ssdk_stamps,
            "dp_stamps": dp_stamps,
        }

        # 3. Current r34/r11 compiled C + ASan/UBSan host suites
        dp_cc = shutil.which("clang") or args.cc
        dp_out = output / "dp-020-multiqueue"
        proc_dp = subprocess.run(
            [
                sys.executable, "-B", str(source_root / "tests/nss-dp-multiqueue/run.py"),
                "--baseline", str(prefix_dp10),
                "--candidate", str(dp_clean),
                "--output", str(dp_out),
                "--cc", dp_cc,
                "--sanitize",
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        (output / "dp-020-multiqueue.stdout").write_text(proc_dp.stdout, encoding="utf-8")
        (output / "dp-020-multiqueue.stderr").write_text(proc_dp.stderr, encoding="utf-8")
        require(proc_dp.returncode == 0, f"DP 020 multiqueue failed: {proc_dp.stderr[-500:]}")
        dp_res = json.loads((dp_out / "RESULT.json").read_text(encoding="utf-8"))
        require(
            dp_res["status"] == "PASS_BASELINE_RUNTIME_WITNESSES_CANDIDATE_AND_MUTATIONS",
            f"unexpected DP 020 status: {dp_res['status']}",
        )
        report["dp_020_multiqueue"] = {
            "status": dp_res["status"],
            "runs": len(dp_res["runs"]),
            "mutations": len(dp_res["mutations"]),
        }

        report["ssdk_054_retention"] = run_054_retention(
            source_root, ssdk_clean, output / "ssdk-after-054", prefix_ssdk41, args.cc,
            output / "ssdk-054-retention",
        )
        report["ssdk_055_056_mib"] = run_055_056_mib(
            source_root, ssdk_clean, output / "ssdk-after-055", output / "ssdk-after-054",
            args.cc, output / "ssdk-055-056-mib",
        )

        # 4. Negative control: unmodified frozen SSDK41 must reject un-reversed r34
        neg_out = output / "negative-r34-rejected"
        neg_proc = subprocess.run(
            [
                sys.executable, "-B", str(SSDK41_SCRIPT),
                "--admission-only",
                "--source-root", str(args.platform41_source_root.resolve()),
                "--ssdk", str(ssdk_clean),
                "--output", str(neg_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        require(neg_proc.returncode != 0, "frozen SSDK41 unexpectedly admitted un-reversed r34")
        report["negative_control_r34_rejected_by_ssdk41"] = True

        # 5. Full unmodified frozen SSDK41 -> 40 -> 39 -> 38 -> legacy campaign
        camp_out = output / "ssdk41-campaign"
        camp_proc = subprocess.run(
            [
                sys.executable, "-B", str(SSDK41_SCRIPT),
                "--source-root", str(args.platform41_source_root.resolve()),
                "--accepted40-source-root", str(args.accepted40_source_root.resolve()),
                "--accepted39-source-root", str(args.accepted39_source_root.resolve()),
                "--baseline-source-root", str(args.baseline_source_root.resolve()),
                "--legacy-source-root", str(args.legacy_source_root.resolve()),
                "--dp", str(prefix_dp10),
                "--ssdk", str(prefix_ssdk41),
                "--cc", args.cc,
                "--output", str(camp_out),
            ],
            capture_output=True,
            text=True,
            timeout=1800,
        )
        (output / "ssdk41-campaign.stdout").write_text(camp_proc.stdout, encoding="utf-8")
        (output / "ssdk41-campaign.stderr").write_text(camp_proc.stderr, encoding="utf-8")
        require(
            camp_proc.returncode == 0,
            f"frozen SSDK41 campaign failed rc={camp_proc.returncode}: {camp_proc.stderr[-800:]}",
        )
        camp_res = json.loads((camp_out / "RESULTS.json").read_text(encoding="utf-8"))
        require(
            camp_res["status"] == "PASS_SSDK41_QUALITY35_RECEIPTS_AND_IMMUTABLE40_39_38_HOST_ONLY",
            f"unexpected SSDK41 campaign status: {camp_res['status']}",
        )
        report["frozen_ssdk41_campaign"] = {
            "status": camp_res["status"],
            "positive_count": camp_res.get("positive_count"),
            "negative_count": camp_res.get("negative_count"),
            "old_witness_count": camp_res.get("old_witness_count"),
        }

        # 6. End-of-run drift check on original prepared trees
        require(clean_inventory(ssdk_dir)[0] == ssdk_before, "prepared SSDK drifted during run")
        require(clean_inventory(dp_dir)[0] == dp_before, "prepared DP drifted during run")
        report["status"] = "PASS_SSDK_R34_DP_R11_AND_FROZEN_SSDK41_CAMPAIGN_HOST_ONLY"
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        save_json(output / "RESULTS.json", report)
        print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
