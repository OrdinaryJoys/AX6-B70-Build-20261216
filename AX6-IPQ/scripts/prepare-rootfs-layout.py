# SPDX-License-Identifier: GPL-2.0-only
"""Order 108 measured startup files on a fresh AX6 stock build only.

The default profile keeps the original kernel and 256 KiB blocks. A separate,
explicit test profile couples 512 KiB, the ARM64 XZ filter and its decoder.
Never change the decoder or the target configuration implicitly.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

IPQ = Path(__file__).resolve().parents[1]
PINS = IPQ / "package-patches/rootfs"
INCLUDE = "include/image.mk"
MAKE = "target/linux/qualcommax/image/Makefile"
KCONFIG = "target/linux/qualcommax/ipq807x/config-default"
SORT = "target/linux/qualcommax/image/ax6-boot.sort"
OPTION = b"CONFIG_TARGET_SQUASHFS_BLOCK_SIZE="
STOCK = b"CONFIG_TARGET_qualcommax_ipq807x_DEVICE_redmi_ax6-stock=y"
SOURCE = {
    INCLUDE: "54b4f5a960ce42285b71a7814c11f95012f07402134389a0eb9cb5e7e667e03a",
    MAKE: "7d2de4e38ae5f82469e17629517240642ab75f62eeb056c5dceb78e07ab74942",
    KCONFIG: "2552e487fc7a81968635652cf3015fa0cb427dbe2984d320d2fd84d99d5027b1",
}
ORDER = "10dfb6336924b465e6e6e68ca3c28ef666e92cd36aeab398fc24c2df70b9930a"
PROFILES = ("ordered256", "arm64512")


def need(test):
    if not test:
        raise ValueError("Unverified AX6 rootfs input or profile")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def direct(p):
    st = p.lstat()
    need(p.absolute() == p.resolve() and stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
    return p.read_bytes()


def shape(source, profile):
    need(profile in PROFILES and {k: sha(v) for k, v in source.items()} == SOURCE)
    seq = direct(PINS / "ax6-boot.sort")
    need(sha(seq) == ORDER and len(seq.splitlines()) == 108)
    paths = set()
    for i, row in enumerate(seq.splitlines()):
        name, val = row.split()
        need(
            re.fullmatch(rb"[a-zA-Z0-9/_.+-]+", name)
            and b".." not in name
            and name[:1].isalnum()
            and name not in paths
            and int(val) == 32767 - i
        )
        paths.add(name)
    result = {**source, SORT: seq}
    marker = b"include $(INCLUDE_DIR)/image.mk\n"
    need(source[MAKE].count(marker) == 1)
    recipe = b"""
# AX6 stock. Priority changes the physical order, never the file selection.
ifeq ($(CONFIG_TARGET_qualcommax_ipq807x_DEVICE_redmi_ax6-stock),y)
  SQUASHFSOPT += -sort $(TOPDIR)/target/linux/qualcommax/image/ax6-boot.sort
"""
    if profile == "arm64512":
        need(b"XZ_DEC_ARM64" not in source[KCONFIG])
        result[KCONFIG] = source[KCONFIG] + b"\nCONFIG_XZ_DEC_ARM64=y\n"
        recipe += b"""  ifneq ($(CONFIG_TARGET_SQUASHFS_BLOCK_SIZE),512)
    $(error AX6 ARM64 layout requires 512 KiB blocks)
  endif
  # kernel-build.mk runs exactly "prereq" before LINUX_DIR/.config exists.
  # Check the resolved compressor and decoder when constructing the image.
  ifneq ($(MAKECMDGOALS),prereq)
    ifneq ($(CONFIG_SQUASHFS_XZ):$(CONFIG_XZ_DEC_ARM64):$(firstword $(SQUASHFSCOMP)),y:y:xz)
      $(error AX6 ARM64 layout requires kernel XZ and ARM64 decoding)
    endif
    SQUASHFSCOMP += -Xbcj arm64
  endif
"""
    result[MAKE] = source[MAKE].replace(marker, marker + recipe + b"endif\n")
    return result


def manifest(profile):
    need(profile in PROFILES)
    data = json.loads(direct(PINS / "manifest.json"))
    need(set(data) == set(PROFILES) and set(data[profile]) == set(SOURCE) | {SORT})
    return data[profile]


def validate(root, profile):
    expect = manifest(profile)
    need({k: sha(direct(root / k)) for k in expect} == expect)
    return expect


def apply(root, profile):
    need(profile in PROFILES)
    lines = direct(root / ".config").splitlines()
    if STOCK not in lines:
        need(profile == "ordered256")
        print("AX6 layout skipped outside stock")
        return
    devices = [
        s
        for s in lines
        if s.startswith(b"CONFIG_TARGET_qualcommax_ipq807x_DEVICE_")
        and s.endswith(b"=y")
    ]
    size = b"256" if profile == "ordered256" else b"512"
    need(
        devices == [STOCK]
        and [s for s in lines if s.startswith(OPTION)] == [OPTION + size]
    )
    need(not os.path.lexists(root / SORT))
    before = {k: direct(root / k) for k in SOURCE}
    output = shape(before, profile)
    need({k: sha(v) for k, v in output.items()} == manifest(profile))
    with (root / SORT).open("xb") as f:
        f.write(output[SORT])
    for k, v in before.items():
        if v != output[k]:
            (root / k).write_bytes(output[k])
    validate(root, profile)
    print("AX6_LAYOUT", profile, ORDER)


if __name__ == "__main__":
    need(len(sys.argv) == 2)
    apply(Path.cwd(), sys.argv[1])
