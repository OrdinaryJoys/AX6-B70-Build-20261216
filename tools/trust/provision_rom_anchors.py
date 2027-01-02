#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline ROM trust-anchor provisioner and verifier (R16-E).

Never generates or embeds private keys in git. Validates real Ed25519 usign
public keys (distinct authority != witness) and optional 64-hex approved-v2
plan pin before staging them into a read-only firmware overlay (etc/).
"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import stat
import sys

PUB_TARGETS = {
    "authority": "etc/ax6-guard-authority.pub",
    "witness": "etc/ax6-guard-witness.pub",
    "update": "etc/ax6-openclash-update.pub",
}
APPROVED_V2_TARGET = "etc/ax6-openclash-approved-v2.sha256"


def read_regular(path: Path, max_bytes: int) -> bytes:
    if path.is_symlink() or not path.exists():
        raise ValueError(f"missing or symlink: {path}")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not (0 < st.st_size <= max_bytes):
        raise ValueError(f"invalid regular file: {path}")
    data = path.read_bytes()
    if len(data) != st.st_size:
        raise ValueError(f"size drift: {path}")
    return data


def parse_usign_ed25519_pubkey(blob: bytes, label: str) -> tuple:
    if len(blob) > 512:
        raise ValueError(f"{label}: pubkey too large")
    lines = blob.split(b"\n")
    if len(lines) != 3 or not lines[0].startswith(b"untrusted comment: ") or lines[2] != b"":
        raise ValueError(f"{label}: invalid usign pubkey framing")
    try:
        raw = base64.b64decode(lines[1], validate=True)
    except Exception as exc:
        raise ValueError(f"{label}: invalid base64") from exc
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise ValueError(f"{label}: expected 42-byte Ed25519 usign pubkey")
    # Return (8-byte key ID, 32-byte raw Ed25519 public key) to match
    # runtime ax6-guard-trust pairwise 32-byte pubkey uniqueness enforcement.
    return raw[2:10], raw[10:42]


def validate_approved_v2(blob: bytes) -> str:
    text = blob.decode("ascii")
    if len(blob) != 65 or not re.fullmatch(r"[0-9a-f]{64}\n", text):
        raise ValueError("approved-v2 pin must be 64 lowercase hex chars + LF (65 bytes)")
    return text.strip()


def write_0644(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError(f"refusing symlink target: {dest}")
    tmp = dest.with_name(dest.name + f".ax6tmp.{os.getpid()}")
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    finally:
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink()


def _check_distinct_keys(fps: dict, pubs: dict) -> None:
    roles = ("authority", "witness", "update")
    if fps["authority"] == fps["witness"]:
        raise ValueError("independent dual-sign keys required: authority and witness key IDs match")
    for i in range(len(roles)):
        for j in range(i + 1, len(roles)):
            a, b = roles[i], roles[j]
            if pubs[a] == pubs[b]:
                raise ValueError(f"independent Ed25519 public keys required: {a} and {b} pubkeys match")


def _safe_overlay(raw_dir: str) -> Path:
    raw = Path(raw_dir)
    if raw.is_symlink():
        raise ValueError("overlay-dir must not be symlink")
    overlay = raw.resolve()
    etc_dir = overlay / "etc"
    if etc_dir.is_symlink():
        raise ValueError("overlay etc/ must not be symlink")
    return overlay


def cmd_stage(args: argparse.Namespace) -> dict:
    overlay = _safe_overlay(args.overlay_dir)
    blobs = {}
    fps = {}
    pubs = {}
    for role in ("authority", "witness", "update"):
        src = Path(getattr(args, role))
        blob = read_regular(src, 512)
        fps[role], pubs[role] = parse_usign_ed25519_pubkey(blob, role)
        blobs[role] = blob
    _check_distinct_keys(fps, pubs)
    approved_hex = None
    if args.approved_v2:
        approved_blob = read_regular(Path(args.approved_v2), 128)
        approved_hex = validate_approved_v2(approved_blob)
    for role, rel in PUB_TARGETS.items():
        write_0644(overlay / rel, blobs[role])
    if approved_hex is not None:
        write_0644(overlay / APPROVED_V2_TARGET, (approved_hex + "\n").encode("ascii"))
    return {
        "status": "PROVISIONED",
        "authority_fp": fps["authority"].hex(),
        "witness_fp": fps["witness"].hex(),
        "update_fp": fps["update"].hex(),
        "approved_v2": approved_hex,
    }


def cmd_verify(args: argparse.Namespace) -> dict:
    overlay = _safe_overlay(args.overlay_dir)
    fps = {}
    pubs = {}
    for role, rel in PUB_TARGETS.items():
        p = overlay / rel
        blob = read_regular(p, 512)
        st = p.lstat()
        if stat.S_IMODE(st.st_mode) != 0o644:
            raise ValueError(f"{rel}: expected mode 0644, got {oct(stat.S_IMODE(st.st_mode))}")
        fps[role], pubs[role] = parse_usign_ed25519_pubkey(blob, role)
    _check_distinct_keys(fps, pubs)
    approved_path = overlay / APPROVED_V2_TARGET
    approved_hex = None
    if approved_path.exists() or approved_path.is_symlink():
        approved_hex = validate_approved_v2(read_regular(approved_path, 128))
    return {
        "status": "VERIFIED",
        "authority_fp": fps["authority"].hex(),
        "witness_fp": fps["witness"].hex(),
        "update_fp": fps["update"].hex(),
        "approved_v2": approved_hex,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AX6 R16-E ROM trust-anchor provisioner/verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_stage = sub.add_parser("stage")
    p_stage.add_argument("--authority", required=True)
    p_stage.add_argument("--witness", required=True)
    p_stage.add_argument("--update", required=True)
    p_stage.add_argument("--approved-v2", default=None)
    p_stage.add_argument("--overlay-dir", required=True)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--overlay-dir", required=True)

    args = ap.parse_args(argv)
    out = cmd_stage(args) if args.cmd == "stage" else cmd_verify(args)
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"provision_rom_anchors ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
