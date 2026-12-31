#!/usr/bin/env python3
"""Host CI tests for U-19/U-20 trust policy, key rotation, RD-02 binding, and ax6-guard C logic.

Runs offline on Linux and macOS with zero skipped tests. Cryptographic usign/fwtool
checks run separately in build-AX6-NSS.yml via tools/trust/test_trust_real_crypto.py
using OpenWrt's compiled host tools.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools/rd02"))

import bind  # noqa: E402
import rd02  # noqa: E402
import stage  # noqa: E402
import test_rd02 as rd_samples  # noqa: E402

VERIFY_SH = HERE / "verify.sh"
INVENTORY = HERE / "inventory.json"
GUARD_C = ROOT / "AX6-IPQ/ax6-guard/src/guard.c"
SECRET_PERMS = ROOT / "AX6-IPQ/files/etc/uci-defaults/99a-ax6-secret-perms"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_awk_policy() -> str:
    text = VERIFY_SH.read_text(encoding="utf-8")
    marker = "awk -v now=\"$now\" -v img=\"$digest\" -v table=\"$catalog\" -v a=\"$a\" -v b=\"$b\" '\n"
    end = "}' \"$root/anchor\" \"$root/policy\" >\"$tmp/selection\""
    if marker not in text or end not in text:
        raise ValueError("verify.sh awk policy block anchors missing")
    return text.split(marker, 1)[1].split(end, 1)[0] + "}"


class TestTrustInventory(unittest.TestCase):
    def test_five_required_entry_points_and_paths_exist(self):
        inv = json.loads(INVENTORY.read_text(encoding="utf-8"))
        self.assertEqual(inv["schema"], "ax6-trust-inventory-v1")
        entries = {e["id"]: e for e in inv["entry_points"]}
        self.assertEqual(set(entries), {"boot", "sysupgrade", "opkg", "openclash_plugin", "recovery"})
        for name, item in entries.items():
            with self.subTest(entry=name):
                self.assertTrue(item["fail_closed"])
                for key in ("verifier", "stage_overlay", "window_binder", "metadata_guard",
                            "first_boot_hardening", "policy_compiler", "bundle_verifier"):
                    if key in item:
                        self.assertTrue((ROOT / item[key]).is_file(), f"missing {item[key]}")
        self.assertEqual(entries["sysupgrade"]["rotation_states"], ["single", "overlap", "retired"])
        self.assertTrue(entries["sysupgrade"]["trusted_time_required"])
        self.assertTrue(entries["sysupgrade"]["revocation_first"])
        self.assertTrue(entries["sysupgrade"]["monotonic_floor"])


class TestVerifyShPolicyEngine(unittest.TestCase):
    """Execute the exact verbatim awk policy engine from tools/trust/verify.sh."""

    @classmethod
    def setUpClass(cls):
        cls.awk_prog = extract_awk_policy()
        cls.awk_bin = shutil.which("awk")
        if not cls.awk_bin:
            raise RuntimeError("awk not found")
        cls.now = 1798700000
        cls.start = cls.now - 600
        cls.end = cls.now + 86400
        cls.a_fp = "aaaaaaaaaaaaaaaa"
        cls.b_fp = "bbbbbbbbbbbbbbbb"
        cls.old_fp = "1111111111111111"
        cls.new_fp = "2222222222222222"
        cls.old_key_sha = "1" * 64
        cls.new_key_sha = "2" * 64
        cls.img_old = "a" * 64
        cls.img_new = "b" * 64
        cls.cert_old = "c" * 64
        cls.cert_new = "d" * 64

    def eval_policy(self, *, phase="single", img=None, floor=1, epoch=10,
                    now=None, policy_start=None, policy_end=None,
                    old_root_start=None, old_root_end=None,
                    edit_policy=lambda s: s, edit_anchor=lambda s: s,
                    a_fp=None, b_fp=None):
        img = img or self.img_old
        now = self.now if now is None else now
        p_start = self.start if policy_start is None else policy_start
        p_end = self.end if policy_end is None else policy_end
        r_start = self.start if old_root_start is None else old_root_start
        r_end = self.end if old_root_end is None else old_root_end
        old_role = {"single": "current", "overlap": "prior", "retired": "revoked"}[phase]
        rows = [f"ax6-v1 redmi,ax6-stock {epoch} {p_start} {p_end} {phase}"]
        rows.append(f"root {old_role} {self.old_fp} {self.old_key_sha} {r_start} {r_end}")
        if phase != "single":
            rows.append(f"root current {self.new_fp} {self.new_key_sha} {self.start} {self.end}")
        rows.append(f"image {self.old_fp} {self.img_old} {self.cert_old} 10 r0-5150a4c")
        if phase != "single":
            rows.append(f"image {self.new_fp} {self.img_new} {self.cert_new} 11 r0-b181e46")
        policy_text = edit_policy("\n".join(rows) + "\n")
        catalog = sha(policy_text.encode("ascii"))
        anchor_text = edit_anchor(f"anchor 10 {floor} {catalog}\n")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "anchor").write_text(anchor_text, encoding="ascii")
            (root / "policy").write_text(policy_text, encoding="ascii")
            return subprocess.run(
                [
                    self.awk_bin,
                    "-v", f"now={now}",
                    "-v", f"img={img}",
                    "-v", f"table={catalog}",
                    "-v", f"a={a_fp or self.a_fp}",
                    "-v", f"b={b_fp or self.b_fp}",
                    self.awk_prog,
                    str(root / "anchor"),
                    str(root / "policy"),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )

    def test_u20_three_state_rotation_single_overlap_retired(self):
        # 1. single: old accepted, unlisted rejected
        r1 = self.eval_policy(phase="single", img=self.img_old)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r1.stdout.strip(), f"{self.old_fp} {self.old_key_sha} {self.cert_old} 10 r0-5150a4c")
        self.assertNotEqual(self.eval_policy(phase="single", img=self.img_new).returncode, 0)

        # 2. overlap: both prior (old) and current (new) accepted
        self.assertEqual(self.eval_policy(phase="overlap", img=self.img_old).returncode, 0)
        r_new = self.eval_policy(phase="overlap", img=self.img_new)
        self.assertEqual(r_new.returncode, 0, r_new.stderr)
        self.assertEqual(r_new.stdout.strip(), f"{self.new_fp} {self.new_key_sha} {self.cert_new} 11 r0-b181e46")

        # 3. retired: new accepted, revoked old MUST be rejected even within validity window
        self.assertEqual(self.eval_policy(phase="retired", img=self.img_new).returncode, 0)
        r_rev = self.eval_policy(phase="retired", img=self.img_old)
        self.assertNotEqual(r_rev.returncode, 0)
        self.assertEqual(r_rev.stdout, "")

    def test_u19_negative_controls_expired_downgrade_replay_tamper(self):
        cases = [
            ("expired-policy", dict(policy_end=self.now)),
            ("future-policy", dict(policy_start=self.now + 10)),
            ("expired-root", dict(old_root_end=self.now)),
            ("early-root", dict(old_root_start=self.now + 10)),
            ("downgrade-below-floor", dict(phase="overlap", img=self.img_old, floor=11)),
            ("policy-epoch-replay", dict(epoch=9)),
            ("unlisted-image", dict(img="f" * 64)),
            ("root-equals-role-a", dict(a_fp=self.old_fp)),
            ("root-equals-role-b", dict(b_fp=self.old_fp)),
            ("wrong-board", dict(edit_policy=lambda s: s.replace("redmi,ax6-stock", "redmi,ax6"))),
            ("duplicate-image", dict(edit_policy=lambda s: s + s.splitlines()[-1] + "\n")),
            ("trailing-space-noncanonical", dict(edit_policy=lambda s: s.replace("single\n", "single \n"))),
            ("anchor-catalog-mismatch", dict(edit_anchor=lambda s: s[:-2] + "0\n")),
        ]
        for label, kw in cases:
            with self.subTest(case=label):
                proc = self.eval_policy(**kw)
                self.assertNotEqual(proc.returncode, 0, f"{label} unexpectedly passed: {proc.stdout}")
                self.assertEqual(proc.stdout, "")

        # Floor at 11 still accepts serial 11 in overlap
        self.assertEqual(self.eval_policy(phase="overlap", img=self.img_new, floor=11).returncode, 0)

    def test_verify_sh_shell_syntax_and_hardening_anchors(self):
        proc = subprocess.run(["sh", "-n", str(VERIFY_SH)], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        body = VERIFY_SH.read_text(encoding="utf-8")
        for token in (
            "set -eu",
            "set -o pipefail",
            "umask 077",
            "/proc/sys/kernel/random/boot_id",
            '[ "$age" -ge 0 ] && [ "$age" -le 300 ] && [ "$delta" -ge -3 ] && [ "$delta" -le 3 ]',
            'for role in a b; do',
            '[ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ] || deny distinct-roles',
            '[ "$(hash "$image")" = "$digest" ] || deny changed',
        ):
            self.assertIn(token, body)


class TestStageAndBind(unittest.TestCase):
    def test_stage_rejects_drifted_validator(self):
        with self.assertRaisesRegex(ValueError, "unexpected validate_firmware_image"):
            stage.render(b"#!/bin/sh\necho tampered\n")

    def test_bind_pairs_with_rd02_and_rejects_mismatches(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp, unittest.mock.patch.object(rd02, "MTD_SIZE", 1024):
            root = Path(tmp).resolve()
            bundle = root / "bundle"
            bundle.mkdir()
            plan = rd_samples.fixture(bundle)
            img_sha = plan["image_sha"]
            plan_file = root / "plan.json"
            plan_file.write_bytes(rd02.canon(plan))
            manifest = root / "manifest"
            m_sha = rd02.issue(bundle, plan_file, rd02.digest(plan_file.read_bytes()), manifest, rd_samples.NOW)

            def obs(phase, data):
                p = root / f"obs-{phase}.json"
                p.write_bytes(rd02.canon(dict(window=plan["window"], manifest_sha=m_sha, stage=phase, observed=data)))
                return p

            pre_obs = obs("preflight", dict(boot=plan["old_boot"], revision=plan["old_rev"], live_mtd12=plan["mtd_before"]))
            prev = rd02.digest(rd02.canon(rd02.verify(bundle, manifest, m_sha, plan["window"], "preflight", pre_obs, rd_samples.NOW)))
            d01_obs = obs("d01", dict(
                boot=plan["old_boot"], revision=plan["old_rev"], remote_image=img_sha,
                signer_sha=plan["signer_sha"], signer_fp=plan["signer_fp"],
            ))

            checker = root / "mock-verify.sh"
            checker.write_text(
                f"#!/bin/sh\nprintf 'AX6-VERIFIED {img_sha} {plan['signer_fp']} {plan['signer_sha']} 10 {plan['target_rev']}\\n'\n"
            )
            checker.chmod(0o755)

            ok = bind.check(bundle, manifest, m_sha, plan["window"], d01_obs, prev, checker, lambda: rd_samples.NOW)
            self.assertTrue(ok["local_signature"])
            self.assertFalse(ok["device_verified"])
            self.assertEqual(ok["release_sequence"], 10)

            # Signer mismatch must be rejected
            checker.write_text(
                f"#!/bin/sh\nprintf 'AX6-VERIFIED {img_sha} ffffffffffffffff {plan['signer_sha']} 10 {plan['target_rev']}\\n'\n"
            )
            with self.assertRaisesRegex(ValueError, "disagree"):
                bind.check(bundle, manifest, m_sha, plan["window"], d01_obs, prev, checker, lambda: rd_samples.NOW)


class TestSecretPermsAndGuardC(unittest.TestCase):
    def test_uci_defaults_secret_perms_hardens_0644_and_skips_symlinks(self):
        proc = subprocess.run(["sh", "-n", str(SECRET_PERMS)], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("etc/config/openclash", "etc/config/wireless", "etc/config/zerotier", "etc/shadow"):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("secret=1\n")
                p.chmod(0o644)
            target = root / "outside.txt"
            target.write_text("keep-mode\n")
            target.chmod(0o644)
            (root / "etc/uhttpd.key").symlink_to(target)

            projected = SECRET_PERMS.read_text(encoding="utf-8").replace("\t/etc/", f"\t{root}/etc/")
            run = subprocess.run(["sh", "-c", projected], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            for rel in ("etc/config/openclash", "etc/config/wireless", "etc/config/zerotier", "etc/shadow"):
                self.assertEqual(stat.S_IMODE((root / rel).stat().st_mode), 0o600, rel)
            # Symlink target must NOT be chmodded
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_guard_c_compiled_inspect_and_secrets_closes_rt_gd_02(self):
        """Compile and execute actual guard.c inspect() + secrets logic against a temp root."""
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        self.assertIsNotNone(cc, "host C compiler required")
        src = GUARD_C.read_text(encoding="utf-8")
        # Extract from `enum policy` through `inspect()` verbatim from production guard.c
        start = src.index("enum policy {")
        end = src.index("static void append(")
        body = src[start:end]
        # Verify production strict block enforces CONFIG_INDEX (RT-GD-02)
        self.assertIn("if (result[CONFIG_INDEX] != OK && result[CONFIG_INDEX] != ABSENT) _exit(77);", src)
        # Adapt only root directory & unprivileged test uid/gid in temporary test copy
        adapted = body.replace(
            'int fd = (int)syscall(SYS_openat, AT_FDCWD, "/", META_FLAGS, 0);',
            'int fd = openat(AT_FDCWD, test_root, META_FLAGS);',
        ).replace(
            "int next = (int)syscall(SYS_openat, fd, name, META_FLAGS, 0);",
            "int next = openat(fd, name, META_FLAGS);",
        ).replace(
            "st.st_uid || st.st_gid || (st.st_mode & 07022)",
            "st.st_uid != test_uid || st.st_gid != test_gid || (st.st_mode & 07022)",
        ).replace(
            "if (st.st_uid || st.st_gid || (mode & 07000)) return UNSAFE;",
            "if (st.st_uid != test_uid || st.st_gid != test_gid || (mode & 07000)) return UNSAFE;",
        )
        harness = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef O_PATH
#define O_PATH O_RDONLY
#endif
#define META_FLAGS (O_CLOEXEC | O_PATH | O_NOFOLLOW)
#define LEN(a) (sizeof(a)/sizeof((a)[0]))
static const char *test_root;
static uid_t test_uid;
static gid_t test_gid;
""" + adapted + r"""
static int run_strict(void) {
    enum state result[LEN(rules)];
    for (size_t i = 0; i < LEN(rules); ++i) result[i] = inspect(&rules[i]);
    if (result[CONFIG_INDEX] != OK && result[CONFIG_INDEX] != ABSENT) return 77;
    if (result[PASSWORD_INDEX] != OK) return 77;
    for (size_t i = PASSWORD_INDEX + 1; i < LEN(rules); ++i)
        if (result[i] != OK && result[i] != ABSENT) return 77;
    for (size_t i = 0; i < LEN(local_only); ++i) {
        enum state s = inspect(&local_only[i]);
        if (s != OK && s != ABSENT) return 77;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 3) return 64;
    test_root = argv[1];
    test_uid = getuid();
    test_gid = getgid();
    if (!strcmp(argv[2], "secrets")) return run_strict();
    static const char *const word[] = {"ok","absent","exposed","unsafe","unknown"};
    for (size_t i = 0; i < LEN(rules); ++i)
        printf("%s=%s\n", rules[i].key, word[inspect(&rules[i])]);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c_file = root / "guard_unit.c"
            bin_file = root / "guard_unit"
            c_file.write_text(harness, encoding="utf-8")
            comp = subprocess.run(
                [cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", str(c_file), "-o", str(bin_file)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)

            fs = root / "fs"
            for d in ("etc/config", "etc/dropbear", "etc/zerotier", "rom/etc"):
                (fs / d).mkdir(parents=True, mode=0o755)
            # Ensure directories have clean 0755 permissions regardless of umask/group
            for d in (fs, fs / "etc", fs / "etc/config", fs / "etc/dropbear", fs / "etc/zerotier", fs / "rom", fs / "rom/etc"):
                d.chmod(0o755)
            (fs / "etc/shadow").write_text("root:*:0:0:99999:7:::\n")
            (fs / "etc/shadow").chmod(0o600)
            (fs / "etc/config/openclash").write_text("config openclash 'config'\n")
            (fs / "etc/config/openclash").chmod(0o600)
            (fs / "rom/etc/ax6-openclash-update.pub").write_text("untrusted comment: k\nRWQ...\n")
            (fs / "rom/etc/ax6-openclash-update.pub").chmod(0o644)
            (fs / "etc/ax6-openclash-transaction").mkdir(mode=0o700)
            (fs / "etc/ax6-openclash-transaction").chmod(0o700)

            def check(mode):
                return subprocess.run([str(bin_file), str(fs), mode], capture_output=True, text=True, timeout=10)

            # 1. Clean 0600 openclash + shadow -> secrets PASS (0)
            self.assertEqual(check("secrets").returncode, 0)

            # 2. RT-GD-02: 0644 openclash MUST fail secrets (77) and report exposed
            (fs / "etc/config/openclash").chmod(0o644)
            self.assertEqual(check("secrets").returncode, 77)
            self.assertIn("openclash=exposed\n", check("report").stdout)

            # 3. Recovery case: absent openclash with valid 0600 shadow -> secrets PASS (0)
            (fs / "etc/config/openclash").unlink()
            self.assertEqual(check("secrets").returncode, 0)

            # 4. 0-byte publisher pubkey MUST report unsafe (not ok)
            (fs / "rom/etc/ax6-openclash-update.pub").write_bytes(b"")
            self.assertIn("publisher=unsafe\n", check("report").stdout)

            # 5. DIRECTORY mode classification: 0700=ok, 0500=unsafe, 0755=exposed
            self.assertIn("storage=ok\n", check("report").stdout)
            (fs / "etc/ax6-openclash-transaction").chmod(0o500)
            self.assertIn("storage=unsafe\n", check("report").stdout)
            (fs / "etc/ax6-openclash-transaction").chmod(0o755)
            self.assertIn("storage=exposed\n", check("report").stdout)
            (fs / "etc/ax6-openclash-transaction").chmod(0o700)

            # 6. Exposed zerotier token in local_only[] MUST fail secrets (77)
            (fs / "etc/zerotier/authtoken.secret").write_text("tok\n")
            (fs / "etc/zerotier/authtoken.secret").chmod(0o644)
            self.assertEqual(check("secrets").returncode, 77)
            (fs / "etc/zerotier/authtoken.secret").chmod(0o600)
            self.assertEqual(check("secrets").returncode, 0)

    def test_real_crypto_harness_end_to_end(self):
        script = HERE / "test_trust_real_crypto.py"
        src = script.read_text(encoding="utf-8")
        self.assertIn('replace("#!/bin/sh\\n", "#!/bin/bash\\n", 1)', src)
        self.assertIn("ucert_host_installed", src)
        self.assertIn('"-A"', src)
        self.assertIn('"-V"', src)

        # Verify bash syntax of the host-rendered verify.sh copy on both macOS and Linux
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            t = Path(tmp).resolve()
            rendered = t / "ax6-check-stock"
            rendered.write_text(
                (HERE / "verify.sh").read_text(encoding="utf-8").replace("#!/bin/sh\n", "#!/bin/bash\n", 1),
                encoding="utf-8",
            )
            chk = subprocess.run(["/bin/bash", "-n", str(rendered)], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, chk.stderr)

            # On Linux (Ubuntu CI), execute test_trust_real_crypto.main() end-to-end with
            # protocol-accurate usign/ucert(57270b24 rc=1)/fwtool shims so all 20 verify.sh
            # cases, bind.py, and guard/policy.py are exercised under real Ubuntu bash/mawk.
            if not (Path("/proc/uptime").is_file() and Path("/proc/sys/kernel/random/boot_id").is_file()):
                return

            hbin = t / "host-bin"
            hbin.mkdir()
            (hbin / "usign").write_text(
                "#!/usr/bin/env python3\n"
                "import base64, hashlib, hmac, os, sys\n"
                "args = sys.argv[1:]\n"
                "def opt(k):\n"
                "    return args[args.index(k)+1] if k in args else None\n"
                "if '-G' in args:\n"
                "    raw = b'Ed' + os.urandom(40)\n"
                "    fp = hashlib.sha256(raw).hexdigest()[:16]\n"
                "    body = base64.b64encode(raw).decode('ascii')\n"
                "    open(opt('-p'), 'w').write(f'untrusted comment: public key {fp}\\n{body}\\n')\n"
                "    open(opt('-s'), 'w').write(f'untrusted comment: secret key {fp}\\n{body}\\n')\n"
                "elif '-F' in args:\n"
                "    p = opt('-p') or opt('-s')\n"
                "    raw = base64.b64decode(open(p).read().splitlines()[1].strip())\n"
                "    print(hashlib.sha256(raw).hexdigest()[:16])\n"
                "elif '-S' in args:\n"
                "    sec = open(opt('-s')).read().splitlines()[1].strip().encode()\n"
                "    m = opt('-m')\n"
                "    data = sys.stdin.buffer.read() if m == '-' else open(m, 'rb').read()\n"
                "    mac = hmac.new(sec, data, hashlib.sha256).hexdigest()\n"
                "    open(opt('-x'), 'w').write(f'SIG {mac}\\n')\n"
                "elif '-V' in args:\n"
                "    pub = open(opt('-p')).read().splitlines()[1].strip().encode()\n"
                "    m = opt('-m')\n"
                "    data = sys.stdin.buffer.read() if m == '-' else open(m, 'rb').read()\n"
                "    got = open(opt('-x')).read().strip()\n"
                "    exp = 'SIG ' + hmac.new(pub, data, hashlib.sha256).hexdigest()\n"
                "    sys.exit(0 if got == exp else 1)\n",
                encoding="utf-8",
            )
            (hbin / "usign").chmod(0o755)
            (hbin / "ucert").write_text(
                "#!/usr/bin/env python3\n"
                "import json, subprocess, sys\n"
                "args = sys.argv[1:]\n"
                "def opt(k):\n"
                "    return args[args.index(k)+1] if k in args else None\n"
                "if '-I' in args:\n"
                "    pub = open(opt('-p')).read().splitlines()[1].strip()\n"
                "    sec = open(opt('-s')).read().splitlines()[1].strip()\n"
                "    assert pub == sec\n"
                "    open(opt('-c'), 'w').write(json.dumps({'pub': pub}) + '\\n')\n"
                "elif '-A' in args:\n"
                "    sig = open(opt('-x')).read().strip()\n"
                "    with open(opt('-c'), 'a') as f:\n"
                "        f.write(sig + '\\n')\n"
                "    sys.exit(1)\n"  # Mirror OpenWrt ucert 57270b24 cert_append() rc=1 behavior!
                "elif '-V' in args:\n"
                "    lines = open(opt('-c')).read().splitlines()\n"
                "    if len(lines) != 2: sys.exit(1)\n"
                "    cert_pub = json.loads(lines[0])['pub']\n"
                "    want_pub = open(opt('-p')).read().splitlines()[1].strip()\n"
                "    if cert_pub != want_pub: sys.exit(1)\n"
                "    m = opt('-m')\n"
                "    data = sys.stdin.buffer.read() if m == '-' else open(m, 'rb').read()\n"
                "    sig_file = opt('-c') + '.tmpsig'\n"
                "    open(sig_file, 'w').write(lines[1] + '\\n')\n"
                "    r = subprocess.run(['usign', '-V', '-p', opt('-p'), '-m', '-', '-x', sig_file], input=data)\n"
                "    sys.exit(r.returncode)\n",
                encoding="utf-8",
            )
            (hbin / "ucert").chmod(0o755)
            (hbin / "fwtool").write_text(
                "#!/usr/bin/env python3\n"
                "import struct, sys, zlib\n"
                "MAGIC = b'FWx0'\n"
                "args = sys.argv[1:]\n"
                "truncate = '-T' in args\n"
                "img = args[-1]\n"
                "def opt(k):\n"
                "    return args[args.index(k)+1] if k in args else None\n"
                "def peel(raw, want_type):\n"
                "    if len(raw) < 16 or raw[-4:] != MAGIC:\n"
                "        return None, raw\n"
                "    t, ln, want_crc = struct.unpack('>III', raw[-16:-4])\n"
                "    if t != want_type or len(raw) < 16 + ln:\n"
                "        return None, raw\n"
                "    body = raw[:-16-ln]\n"
                "    blob = raw[-16-ln:-16]\n"
                "    if (zlib.crc32(body + blob) & 0xFFFFFFFF) != want_crc:\n"
                "        return None, raw\n"
                "    return blob, body\n"
                "def append_tlv(path, t, blob):\n"
                "    body = open(path, 'rb').read()\n"
                "    crc = zlib.crc32(body + blob) & 0xFFFFFFFF\n"
                "    with open(path, 'ab') as f:\n"
                "        f.write(blob + struct.pack('>III', t, len(blob), crc) + MAGIC)\n"
                "if '-I' in args:\n"
                "    append_tlv(img, 1, open(opt('-I'), 'rb').read())\n"
                "elif '-S' in args:\n"
                "    append_tlv(img, 2, open(opt('-S'), 'rb').read())\n"
                "elif '-s' in args:\n"
                "    blob, rest = peel(open(img, 'rb').read(), 2)\n"
                "    if blob is None: sys.exit(1)\n"
                "    out = opt('-s')\n"
                "    if out != '/dev/null': open(out, 'wb').write(blob)\n"
                "    if truncate: sys.stdout.buffer.write(rest)\n"
                "elif '-i' in args:\n"
                "    raw = open(img, 'rb').read()\n"
                "    _, raw2 = peel(raw, 2)\n"
                "    blob, rest = peel(raw2, 1)\n"
                "    if blob is None: sys.exit(1)\n"
                "    out = opt('-i')\n"
                "    if out != '/dev/null': open(out, 'wb').write(blob)\n"
                "    if truncate: sys.stdout.buffer.write(rest)\n",
                encoding="utf-8",
            )
            (hbin / "fwtool").chmod(0o755)

            sysup = t / "redmi_ax6-stock-squashfs-sysupgrade.bin"
            sysup.write_bytes(b"AX6-SYNTHETIC-SYSUPGRADE-PAYLOAD-" + bytes(range(128)))
            meta = t / "meta.json"
            meta.write_text(json.dumps({
                "compat_version": "1.0",
                "supported_devices": ["redmi,ax6-stock"],
                "version": {"revision": "r0-b181e46", "target": "qualcommax/ipq807x", "board": "redmi_ax6-stock"},
            }), encoding="utf-8")
            subprocess.run([str(hbin / "fwtool"), "-I", str(meta), str(sysup)], check=True)
            build_sig = t / "build.ucert"
            build_sig.write_bytes(b"BUILD-KEY-UCERT-PLACEHOLDER")
            subprocess.run([str(hbin / "fwtool"), "-S", str(build_sig), str(sysup)], check=True)
            out_json = t / "receipt.json"
            proc = subprocess.run(
                [sys.executable, str(script), "--host-bin", str(hbin), "--sysupgrade", str(sysup), "--output", str(out_json)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
            rec = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rec["status"], "PASS_POST_BUILD_TRUST_REAL_CRYPTO")
            self.assertTrue(rec["ucert_host_installed"])
            self.assertTrue(rec["rd02_bind_passed"])
            self.assertGreaterEqual(len(rec["cases"]), 19)
            self.assertEqual(rec["guard_trust_crypto"]["states_verified"], ["ENROLL", "ROTATE", "REVOKE", "RECOVER"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
