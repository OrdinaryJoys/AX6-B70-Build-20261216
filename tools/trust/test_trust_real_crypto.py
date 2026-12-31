#!/usr/bin/env python3
"""Post-build real-crypto U-19/U-20 verification using OpenWrt host usign & fwtool (R14.6).

Runs inside build-AX6-NSS.yml after firmware compilation against the newly built
redmi_ax6-stock-squashfs-sysupgrade.bin using OpenWrt's real compiled host tools
(staging_dir/host/bin/usign and staging_dir/host/bin/fwtool). Never modifies the
firmware artifact or touches any device.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools/rd02"))

import bind  # noqa: E402
import rd02  # noqa: E402
import test_rd02 as rd_samples  # noqa: E402


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cmd(argv: list[str], *, input_bytes: bytes | None = None, env: dict | None = None,
            check: bool = True, timeout: int = 90) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, input=input_bytes, env=env, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise ValueError(f"cmd failed ({proc.returncode}): {argv}: {proc.stderr.decode(errors='replace')}")
    return proc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host-bin", type=Path, required=True, help="openwrt/staging_dir/host/bin")
    ap.add_argument("--sysupgrade", type=Path, required=True, help="built sysupgrade.bin")
    ap.add_argument("--output", type=Path, required=True, help="JSON receipt path")
    args = ap.parse_args(argv)

    host_bin = args.host_bin.resolve()
    usign = host_bin / "usign"
    fwtool = host_bin / "fwtool"
    ucert_real = host_bin / "ucert"
    require(usign.is_file() and os.access(usign, os.X_OK), f"missing real host usign: {usign}")
    require(fwtool.is_file() and os.access(fwtool, os.X_OK), f"missing real host fwtool: {fwtool}")
    sysupgrade = args.sysupgrade.resolve()
    require(sysupgrade.is_file() and sysupgrade.stat().st_size > 0, f"missing sysupgrade: {sysupgrade}")

    receipt: dict = {
        "status": "FAILED",
        "scope": "POST_BUILD_REAL_USIGN_FWTOOL_CRYPTO_HOST_ONLY",
        "usign_real": True,
        "fwtool_real": True,
        "ucert_host_installed": ucert_real.is_file() and os.access(ucert_real, os.X_OK),
        "sysupgrade_file": sysupgrade.name,
        "sysupgrade_sha256": sha(sysupgrade),
        "cases": [],
        "guard_trust_crypto": {},
        "device_verified": False,
        "release_approved": False,
    }

    with tempfile.TemporaryDirectory(prefix="ax6-trust-crypto-") as tmp:
        work = Path(tmp).resolve()
        tools_dir = work / "bin"
        tools_dir.mkdir()
        root_dir = work / "rom-trust"
        root_dir.mkdir()
        clock_file = work / "trusted-time"

        # Symlink real compiled usign & fwtool into private bin
        (tools_dir / "usign").symlink_to(usign)
        (tools_dir / "fwtool").symlink_to(fwtool)
        tool_env = {**os.environ, "PATH": f"{tools_dir}:{os.environ.get('PATH', '')}"}

        # Provide jsonfilter via python3 using real fwtool -i JSON output
        jf = tools_dir / "jsonfilter"
        jf.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "path = sys.argv[sys.argv.index('-i') + 1]\n"
            "expr = sys.argv[sys.argv.index('-e') + 1]\n"
            "data = json.load(open(path))\n"
            "mapping = {\n"
            "  '@.compat_version': data.get('compat_version', ''),\n"
            "  '@.version.revision': (data.get('version') or {}).get('revision', ''),\n"
            "  '@.version.target': (data.get('version') or {}).get('target', ''),\n"
            "  '@.version.board': (data.get('version') or {}).get('board', ''),\n"
            "  '@.supported_devices[*]': ' '.join(data.get('supported_devices') or []),\n"
            "}\n"
            "print(mapping.get(expr, ''))\n",
            encoding="utf-8",
        )
        jf.chmod(0o755)

        # ucert adapter backed by REAL host usign -V when host ucert is not selected in .config-stock
        ucert_bin = tools_dir / "ucert"
        if receipt["ucert_host_installed"]:
            ucert_bin.symlink_to(ucert_real)
        else:
            ucert_bin.write_text(
                f"#!/bin/sh\nset -eu\n"
                f"cert=''; pub=''\n"
                f"while [ $# -gt 0 ]; do\n"
                f"  case \"$1\" in\n"
                f"    -c) cert=$2; shift 2;;\n"
                f"    -p) pub=$2; shift 2;;\n"
                f"    -m) shift 2;;\n"
                f"    -V) shift;;\n"
                f"    *) shift;;\n"
                f"  esac\n"
                f"done\n"
                f"exec {usign} -V -m - -x \"$cert\" -p \"$pub\"\n",
                encoding="utf-8",
            )
            ucert_bin.chmod(0o755)

        # 1. Inspect REAL newly built sysupgrade.bin metadata via real fwtool -i
        meta_path = work / "built-meta.json"
        run_cmd([str(fwtool), "-q", "-i", str(meta_path), str(sysupgrade)])
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        require(meta.get("compat_version") == "1.0", f"unexpected compat_version: {meta}")
        require(meta.get("version", {}).get("target") == "qualcommax/ipq807x", f"unexpected target: {meta}")
        require(meta.get("version", {}).get("board") == "redmi_ax6-stock", f"unexpected board: {meta}")
        require("redmi,ax6-stock" in (meta.get("supported_devices") or []), f"missing supported_devices: {meta}")
        built_rev = meta["version"]["revision"]
        receipt["built_metadata"] = meta

        # 2. Generate real Ed25519 keys with real host usign
        def gen_key(label: str) -> tuple[Path, Path, str, str]:
            pub = work / f"{label}.pub"
            sec = work / f"{label}.sec"
            run_cmd([str(usign), "-G", "-p", str(pub), "-s", str(sec)])
            fp = run_cmd([str(usign), "-F", "-p", str(pub)]).stdout.decode().strip()
            require(len(fp) == 16, f"unexpected fingerprint {fp}")
            shutil.copyfile(pub, root_dir / f"{fp}.pub")
            return pub, sec, fp, sha(pub)

        pub_a, sec_a, _, _ = gen_key("a")
        pub_b, sec_b, _, _ = gen_key("b")
        shutil.copyfile(pub_a, root_dir / "a.pub")
        shutil.copyfile(pub_b, root_dir / "b.pub")
        pub_old, sec_old, fp_old, sha_old = gen_key("old")
        pub_new, sec_new, fp_new, sha_new = gen_key("new")

        def strip_signature_if_present(src: Path, dst: Path) -> None:
            has_sig = run_cmd([str(fwtool), "-q", "-s", "/dev/null", str(src)], check=False).returncode == 0
            if has_sig:
                raw = run_cmd([str(fwtool), "-q", "-T", "-s", "/dev/null", str(src)]).stdout
                dst.write_bytes(raw)
            else:
                shutil.copyfile(src, dst)

        # 3. Create two real-fwtool-signed copies of the newly built sysupgrade (never mutating original)
        def make_signed_image(name: str, pub: Path, sec: Path, revision: str) -> tuple[Path, Path, Path]:
            img = work / name
            stripped = work / (name + ".stripped")
            strip_signature_if_present(sysupgrade, stripped)
            m2_path = work / (name + ".meta")
            if revision != built_rev:
                m2 = dict(meta, version=dict(meta["version"], revision=revision))
                m2_path.write_text(json.dumps(m2), encoding="utf-8")
                img_plain = work / (name + ".plain")
                plain_bytes = run_cmd([str(fwtool), "-q", "-T", "-i", "/dev/null", str(stripped)]).stdout
                img_plain.write_bytes(plain_bytes)
                run_cmd([str(fwtool), "-I", str(m2_path), str(img_plain)])
                stripped = img_plain
            else:
                m2_path.write_text(json.dumps(meta), encoding="utf-8")
            sig = work / (name + ".sig")
            run_cmd([str(usign), "-S", "-s", str(sec), "-m", str(stripped), "-x", str(sig)], env=tool_env)
            if receipt["ucert_host_installed"]:
                cert = work / (name + ".ucert")
                run_cmd([str(ucert_bin), "-I", "-c", str(cert), "-p", str(pub), "-s", str(sec)], env=tool_env)
                before = cert.read_bytes()
                # At pinned OpenWrt ucert 57270b24, cert_append() returns write_file()'s Boolean (1 on success).
                app = run_cmd([str(ucert_bin), "-A", "-c", str(cert), "-x", str(sig)], env=tool_env, check=False)
                after = cert.read_bytes()
                require(
                    app.returncode in (0, 1) and not app.stderr and after.startswith(before) and len(after) > len(before),
                    f"ucert -A failed: rc={app.returncode} err={app.stderr.decode(errors='replace')!r}",
                )
                # Independently verify the real ucert chain + signature before attaching with fwtool.
                run_cmd([str(ucert_bin), "-V", "-m", str(stripped), "-c", str(cert), "-p", str(pub)], env=tool_env)
                sig_blob = cert
            else:
                sig_blob = sig
            shutil.copyfile(stripped, img)
            run_cmd([str(fwtool), "-S", str(sig_blob), str(img)], env=tool_env)
            return img, sig_blob, m2_path

        img_old, sig_old, _ = make_signed_image("img-old.bin", pub_old, sec_old, built_rev)
        img_new, sig_new, meta_new = make_signed_image("img-new.bin", pub_new, sec_new, "r0-feedcafe")

        # Unsigned image (real built sysupgrade guaranteed free of signature trailer)
        img_unsigned = work / "img-unsigned.bin"
        strip_signature_if_present(sysupgrade, img_unsigned)

        # Bit-flipped image (invalidates fwtool trailer CRC32 -> fwtool -s rejects as missing-signature)
        img_corrupt_crc = work / "img-corrupt-crc.bin"
        corrupt_bytes = bytearray(img_new.read_bytes())
        corrupt_bytes[64] ^= 0xFF
        img_corrupt_crc.write_bytes(bytes(corrupt_bytes))

        # Re-framed different body with valid fwtool CRC32 carrying sig_new -> passes fwtool -s
        # and forces real ucert/usign cryptographic signature rejection ("signature")!
        img_diff_body = work / "img-diff-body.bin"
        img_diff_body.write_bytes(b"different local test payload for cryptographic rejection\n")
        run_cmd([str(fwtool), "-I", str(meta_new), str(img_diff_body)], env=tool_env)
        run_cmd([str(fwtool), "-S", str(sig_new), str(img_diff_body)], env=tool_env)

        # Render test copy of real tools/trust/verify.sh pointing at temp root, clock, and real host tools.
        # Ubuntu /bin/sh is dash (no pipefail); OpenWrt target /bin/sh is BusyBox ash (supports pipefail).
        # Use /bin/bash in the temporary host test copy while leaving frozen tools/trust/verify.sh untouched.
        verifier = work / "ax6-check-stock"
        v_src = (HERE / "verify.sh").read_text(encoding="utf-8")
        v_src = (
            v_src.replace("#!/bin/sh\n", "#!/bin/bash\n", 1)
            .replace("/rom/etc/ax6-trust", str(root_dir))
            .replace("/var/run/ax6-trusted-time", str(clock_file))
            .replace("/usr/bin/usign", str(tools_dir / "usign"))
            .replace("/usr/bin/ucert", str(tools_dir / "ucert"))
            .replace("/usr/bin/fwtool", str(tools_dir / "fwtool"))
            .replace("PATH=/usr/bin:/usr/sbin:/bin:/sbin", f"PATH={tools_dir}:/usr/bin:/usr/sbin:/bin:/sbin")
        )
        verifier.write_text(v_src, encoding="utf-8")
        verifier.chmod(0o755)

        start = int(time.time()) - 600
        end = start + 86400

        def write_clock(offset: int = 0, boot_override: str | None = None) -> None:
            up = int(float(Path("/proc/uptime").read_text().split()[0]))
            boot = boot_override or Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            clock_file.write_text(f"{boot} {up} {int(time.time()) + offset}\n", encoding="utf-8")

        def write_policy(phase: str = "single", floor: int = 1, epoch: int = 10,
                         expires: int | None = None, edit=lambda s: s) -> None:
            old_role = {"single": "current", "overlap": "prior", "retired": "revoked"}[phase]
            rows = [f"ax6-v1 redmi,ax6-stock {epoch} {start} {expires or end} {phase}"]
            rows.append(f"root {old_role} {fp_old} {sha_old} {start} {end}")
            if phase != "single":
                rows.append(f"root current {fp_new} {sha_new} {start} {end}")
            rows.append(f"image {fp_old} {sha(img_old)} {sha(sig_old)} 10 {built_rev}")
            if phase != "single":
                rows.append(f"image {fp_new} {sha(img_new)} {sha(sig_new)} 11 r0-feedcafe")
            cat = root_dir / "policy"
            cat.write_text(edit("\n".join(rows) + "\n"), encoding="utf-8")
            run_cmd([str(usign), "-S", "-m", str(cat), "-x", str(root_dir / "policy.a.sig"), "-s", str(sec_a)])
            run_cmd([str(usign), "-S", "-m", str(cat), "-x", str(root_dir / "policy.b.sig"), "-s", str(sec_b)])
            (root_dir / "anchor").write_text(f"anchor 10 {floor} {sha(cat)}\n", encoding="utf-8")

        def trial(label: str, image_path: Path, expect_reject: str | None = None) -> None:
            proc = run_cmd([str(verifier), str(image_path)], check=False)
            out = proc.stdout.decode(errors="replace")
            err = proc.stderr.decode(errors="replace")
            if expect_reject is None:
                require(proc.returncode == 0 and out.startswith("AX6-VERIFIED "),
                        f"{label} expected PASS, got rc={proc.returncode} out={out!r} err={err!r}")
            else:
                require(proc.returncode != 0 and f"AX6 trust rejected {expect_reject}" in err and not out,
                        f"{label} expected reject {expect_reject!r}, got rc={proc.returncode} out={out!r} err={err!r}")
            receipt["cases"].append({"case": label, "expected": expect_reject or "PASS", "passed": True})

        # Execute full U-19 7-state + U-20 3-state matrix with REAL usign + fwtool!
        write_clock()
        write_policy("single")
        trial("u19_trusted_single", img_old)
        trial("u19_unlisted_image", img_new, "policy")
        write_policy("overlap")
        trial("u20_overlap_old", img_old)
        trial("u20_overlap_new", img_new)
        trial("u19_corrupted_payload", img_corrupt_crc, "policy")
        # Even if policy mistakenly whitelists bit-flipped digest, real fwtool trailer CRC32 MUST reject
        write_policy("overlap", edit=lambda s: s.replace(sha(img_new), sha(img_corrupt_crc)))
        trial("u19_bitflip_crc_corrupted", img_corrupt_crc, "missing-signature")
        # Even if policy mistakenly whitelists re-framed different body (valid fwtool CRC32), real ucert/usign MUST reject
        write_policy("overlap", edit=lambda s: s.replace(sha(img_new), sha(img_diff_body)))
        trial("u19_different_signed_body", img_diff_body, "signature")
        # Even if policy mistakenly whitelists unsigned digest, real fwtool MUST reject missing-signature
        write_policy("overlap", edit=lambda s: s.replace(sha(img_new), sha(img_unsigned)))
        trial("u19_unsigned_image", img_unsigned, "missing-signature")
        # Wrong signer key for valid fingerprint
        write_policy("overlap", edit=lambda s: s.replace(f"image {fp_new} {sha(img_new)}", f"image {fp_old} {sha(img_new)}"))
        trial("u19_wrong_signer_key", img_new, "signature")
        # Certificate digest mismatch
        write_policy("overlap", edit=lambda s: s.replace(sha(sig_new), "1" * 64))
        trial("u19_certificate_mismatch", img_new, "certificate")
        # Revision identity mismatch
        write_policy("overlap", edit=lambda s: s.replace("r0-feedcafe", "r0-1111111"))
        trial("u19_revision_identity_mismatch", img_new, "identity")
        # U-20 retired phase: new accepted, revoked old rejected!
        write_policy("retired")
        trial("u20_retired_new_ok", img_new)
        trial("u20_retired_old_revoked", img_old, "policy")
        # Downgrade below monotonic floor
        write_policy("overlap", floor=11)
        trial("u19_downgrade_below_floor", img_old, "policy")
        trial("u19_at_floor_ok", img_new)
        # Expired policy
        write_policy("single", expires=start + 100)
        trial("u19_expired_policy", img_old, "policy")
        # Clock witness negative controls
        write_policy("single")
        clock_file.unlink()
        trial("u19_no_clock", img_old, "time-source")
        write_clock(boot_override="00000000-0000-4000-8000-000000000000")
        trial("u19_wrong_boot", img_old, "boot")
        write_clock(offset=-500)
        trial("u19_stale_clock", img_old, "stale-clock")
        write_clock()
        # Dual-role key abuse
        shutil.copyfile(root_dir / "a.pub", root_dir / "b.pub")
        shutil.copyfile(root_dir / "policy.a.sig", root_dir / "policy.b.sig")
        trial("u19_same_dual_role_key", img_old, "distinct-roles")
        shutil.copyfile(pub_b, root_dir / "b.pub")
        trial("u19_bad_second_role_sig", img_old, "role-b")
        write_policy("single")

        # 4. Pair real crypto verifier with RD-02 bind.py
        bundle = work / "rd02-bundle"
        bundle.mkdir()
        old_mtd = rd02.MTD_SIZE
        rd02.MTD_SIZE = 1024
        try:
            plan = rd_samples.fixture(bundle)
            shutil.copyfile(img_old, bundle / "image.bin")
            plan.update(image_sha=sha(img_old), target_rev=built_rev, signer_sha=sha_old, signer_fp=fp_old)
            p_file = work / "rd02-plan.json"
            p_file.write_bytes(rd02.canon(plan))
            m_file = work / "rd02-manifest"
            m_sha = rd02.issue(bundle, p_file, sha(p_file), m_file, rd_samples.NOW)
            obs_pre = work / "obs-pre.json"
            obs_pre.write_bytes(rd02.canon(dict(
                window=plan["window"], manifest_sha=m_sha, stage="preflight",
                observed=dict(boot=plan["old_boot"], revision=plan["old_rev"], live_mtd12=plan["mtd_before"]),
            )))
            prev = rd02.digest(rd02.canon(rd02.verify(bundle, m_file, m_sha, plan["window"], "preflight", obs_pre, rd_samples.NOW)))
            obs_d01 = work / "obs-d01.json"
            obs_d01.write_bytes(rd02.canon(dict(
                window=plan["window"], manifest_sha=m_sha, stage="d01",
                observed=dict(boot=plan["old_boot"], revision=plan["old_rev"], remote_image=plan["image_sha"],
                              signer_sha=plan["signer_sha"], signer_fp=plan["signer_fp"]),
            )))
            bound = bind.check(bundle, m_file, m_sha, plan["window"], obs_d01, prev, verifier, lambda: rd_samples.NOW)
            require(bound["local_signature"] is True and bound["revision"] == built_rev, f"bind failed: {bound}")
            receipt["rd02_bind_passed"] = True
        finally:
            rd02.MTD_SIZE = old_mtd

        # 5. Real usign cryptographic test of tools/guard/policy.py (ENROLL -> ROTATE -> REVOKE -> RECOVER)
        pol = runpy.run_path(str(ROOT / "tools/guard/policy.py"))
        _, sec_auth, _, _ = gen_key("guard_auth")
        pub_auth = work / "guard_auth.pub"
        _, sec_wit, _, _ = gen_key("guard_wit")
        pub_wit = work / "guard_wit.pub"
        pub_rom, _, _, _ = gen_key("guard_rom")
        pub_p1, _, _, _ = gen_key("guard_p1")
        pub_p2, _, _, _ = gen_key("guard_p2")
        pub_p3, _, _, _ = gen_key("guard_p3")

        def key_body(path: Path) -> str:
            return path.read_text(encoding="utf-8").splitlines()[1].strip()

        base = f"AX6-TRUST-1 {key_body(pub_rom)}\n".encode("ascii")
        g1, _ = pol["propose"](base, "ENROLL", "publisher", key_body(pub_p1))
        g2, _ = pol["propose"](g1, "ROTATE", "publisher", key_body(pub_p2))
        g3, _ = pol["propose"](g2, "REVOKE", "publisher", "-")
        g4, closure = pol["propose"](g3, "RECOVER", "publisher", key_body(pub_p3))
        require(pol["parse"](g4) == (5, "active"), "unexpected guard policy parse state")
        p4_file = work / "guard.policy"
        p4_sig = work / "guard.policy.sig"
        c4_file = work / "guard.closure"
        c4_sig = work / "guard.closure.sig"
        p4_file.write_bytes(g4)
        c4_file.write_bytes(closure)
        run_cmd([str(usign), "-S", "-s", str(sec_auth), "-m", str(p4_file), "-x", str(p4_sig)])
        run_cmd([str(usign), "-S", "-s", str(sec_wit), "-m", str(c4_file), "-x", str(c4_sig)])
        run_cmd([str(usign), "-V", "-p", str(pub_auth), "-m", str(p4_file), "-x", str(p4_sig)])
        run_cmd([str(usign), "-V", "-p", str(pub_wit), "-m", str(c4_file), "-x", str(c4_sig)])
        # Negative: wrong key must fail real usign verification
        bad = run_cmd([str(usign), "-V", "-p", str(pub_wit), "-m", str(p4_file), "-x", str(p4_sig)], check=False)
        require(bad.returncode != 0, "wrong key verified guard policy")
        receipt["guard_trust_crypto"] = {
            "states_verified": ["ENROLL", "ROTATE", "REVOKE", "RECOVER"],
            "authority_sig_verified": True,
            "witness_closure_sig_verified": True,
            "wrong_key_rejected": True,
        }

    receipt["status"] = "PASS_POST_BUILD_TRUST_REAL_CRYPTO"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": receipt["status"],
        "cases": len(receipt["cases"]),
        "usign_real": receipt["usign_real"],
        "fwtool_real": receipt["fwtool_real"],
        "ucert_host_installed": receipt["ucert_host_installed"],
        "rd02_bind_passed": receipt.get("rd02_bind_passed"),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
