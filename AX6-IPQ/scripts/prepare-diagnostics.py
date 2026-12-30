#!/usr/bin/env python3
"""R13 offline build metadata. Apply once on an exclusive disposable checkout after the miniupnpd overlay.
No partial staging is accepted. Discard a failed staging tree before trying again.
"""
from pathlib import Path
import os, hashlib, stat, sys, tempfile

BEFORE = {
    "feeds/packages/net/miniupnpd/Makefile": "5d18e78eb59dbd5e64a316db9fefd21c6be0d9dba8920b225485bb84f145c908",
    "feeds/packages/net/miniupnpd/patches/010-upnp-igdv2-compat.patch": "dee6e7b7cd015b1b1b724fa7aca639efebbfdf9760b4360e7e9cb19289ef61d5",
    "feeds/packages/net/miniupnpd/patches/040-improve-logging.patch": "69fb7a80e422b6533086b48c1a531eb2eb20c068a8a7f0722fc11ce905e83f23",
    "feeds/packages/net/miniupnpd/patches/900-miniupnpd-format-xml-to-make-some-app-happy.patch": "0dee7611dcb4a737b3c55af114154b5a15bc6fc4bc03e6fdc7d227ffc3e75a9b",
    "feeds/packages/net/openvpn-easy-rsa/Makefile": "d1463abefe4535a2f65b8bce6d1f3f262a482088df58f8a7ce24b56aeec0dba4",
    "feeds/packages/net/openvpn-easy-rsa/patches/100-Make-package-reproducible.patch": "7ed157e859741c06b6fcdd7d380d9f3692c238297883a353728e5c38d09b995d",
    "package/libs/libevent2/Makefile": "f3f28398ae77809e7c1cd76238e456c3389a0c4b247fa9e197a241f1acb13842",
    "package/libs/libevent2/patches/001-relative-cmake.patch": "17797de7a915f721b78c9d522c9d12999267e97dc73983cb71af236b9d1dbc2b",
    "package/libs/libevent2/patches/002-cmake4.patch": "00d0445d47c7cc5567f6e9b51fe8d1ebe19206fa0229a6817d56ea794f5a4780",
    "tools/libtool/Makefile": "3d231b7574b9ae3a365a890fbaf88e7a834841bd1e8b772cf3613720f5c30651",
    "tools/libtool/patches/000-relocatable.patch": "9d87bee021aca6eec51904577effa11a23f759275f8fa947583d73d5c70488c7",
    "tools/libtool/patches/001-always-install-aux.patch": "b92840f1a205e0946c721ecc4884d5be88d8cda37aee349eee752c69afe2a329",
    "tools/libtool/patches/100-libdir-fixes.patch": "a19706309998317b0c362d127e843071c31e6011b5d59db5bde12542f6531082",
    "tools/libtool/patches/110-dont-use-target-dir-for-relinking.patch": "847baad03331c1664ef14e11a9b5d730f470e65b72778a56030e6e32b9dad6a0",
    "tools/libtool/patches/120-strip-unsafe-dirs-for-relinking.patch": "19230f382f2768104352acde6e880d1fef24a32ca578f3881c4830db472afb2a",
    "tools/libtool/patches/140-don-t-quote-SHELL-in-Makefile.am.patch": "f2d4b44f7f698115393ac6a2d3650ceea62cbba7a5be8645ae36e99b40deb808",
    "tools/libtool/patches/200-openwrt-branding.patch": "4f037ccb79415c129a332408d243c0e53eab46162c97adea3118ef07b1797da9"
}
AFTER = {
    "feeds/packages/net/miniupnpd/patches/910-release-version.patch": "6b4147a507a3c1049b230dd16385be0b3b6e2067f6e2569bc61e5129531e693e",
    "feeds/packages/net/openvpn-easy-rsa/Makefile": "20666479511072c9d562efb4acaa8cafebef600e0e4078c52671b89a46fa3886",
    "feeds/packages/net/openvpn-easy-rsa/patches/101-unix-archive-metadata.patch": "3be5a57c36db684fed13b32a2c5f839b5c692e362dcd88e2444b7eafef3cfc11",
    "package/libs/libevent2/patches/003-release-version.patch": "2697c6a96e2a05febb04f08d7aa3322ec7ee02c3a31d72460012f69c9034f527",
    "tools/libtool/patches/210-respect-skip-git.patch": "a87313479ed86bdc0a8b87f3182b5ef727925455fed66cf25677c02d90d589a1"
}
NEW = {
    'feeds/packages/net/miniupnpd/patches/910-release-version.patch': b'--- a/Makefile.linux_nft\n+++ b/Makefile.linux_nft\n@@ -61,7 +61,7 @@\n SYSTEMDUNITDIR = $(LIBDIR)/systemd/system\n \n include config.mk\n-include $(SRCDIR)/gitrev.mk\n+# Release archive: do not inherit a Git ref from CI or the parent tree.\n include $(SRCDIR)/objects.mk\n \n # sources in the netfilter_nft/ directory\n',
    'feeds/packages/net/openvpn-easy-rsa/patches/101-unix-archive-metadata.patch': b'--- a/build/build-dist.sh\n+++ b/build/build-dist.sh\n@@ -119,6 +119,15 @@\n \t# FreeBSD does not accept -i without argument in a way also acceptable by GNU sed\n+\tcase ${SOURCE_DATE_EPOCH-} in\n+\t\t\'\'|*[!0-9]*) die \'Missing or invalid SOURCE_DATE_EPOCH\' ;;\n+\tesac\n+\t# PAX comment from this exact release tarball, independent of the host checkout.\n+\tcase ${EASYRSA_ARCHIVE_ID-} in\n+\t\t9b01dba67d811cea1b918ed1a0f146dead31beabc85b96abe4b09ffc75129099)\n+\t\t\tarchive_head=3f60a68702713161ab44f9dd80ce01f588ca49ac ;;\n+\t\t*) die \'Unverified Easy-RSA archive identity\' ;;\n+\tesac\n \tsed -i.tmp -e "s/~VER~/$VERSION/" \\\n-\t\t   -e "s/~DATE~/$(SOURCE_DATE_EPOCH)/" \\\n-\t\t   -e "s/~HOST~/$(hostname -s)/" \\\n-\t\t   -e "s/~GITHEAD~/$(git rev-parse HEAD)/" \\\n+\t\t   -e "s/~DATE~/$SOURCE_DATE_EPOCH/" \\\n+\t\t   -e "s/~HOST~/archive/" \\\n+\t\t   -e "s/~GITHEAD~/$archive_head/" \\\n \t\t   "$DIST_ROOT/unix/$PV/easyrsa" || die "Cannot update easyrsa version data"\n',
    'package/libs/libevent2/patches/003-release-version.patch': b'--- a/cmake/VersionViaGit.cmake\n+++ b/cmake/VersionViaGit.cmake\n@@ -28,7 +28,8 @@\n \n \tfind_package(Git)\n \n-\tif (GIT_FOUND)\n+\t# Never infer a release tarball version from the enclosing checkout.\n+\tif (GIT_FOUND AND EXISTS "${PROJECT_SOURCE_DIR}/.git")\n \t\texecute_process(\n \t\t\tCOMMAND\n \t\t\t\t${GIT_EXECUTABLE} describe --abbrev=0 --always\n',
    'tools/libtool/patches/210-respect-skip-git.patch': b'--- a/bootstrap\n+++ b/bootstrap\n@@ -3053,7 +3053,8 @@\n     $require_libtoolize\n \n     test true = "$gnulib_tool" || {\n-      $require_gnulib_git_submodules\n+      # The release build uses the local, pinned gnulib source.\n+      $opt_skip_git || $require_gnulib_git_submodules\n \n       # bootstrap.conf written for gnulib bootstrap expects\n       # gnulib_tool_option_extras to which --no-changelog is appended,\n',
}
EASY = 'feeds/packages/net/openvpn-easy-rsa/Makefile'


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(root, expected):
    for name, digest in expected.items():
        f = root / name
        require(f.resolve(strict=True) == f, 'indirect input ' + name)
        mode = f.lstat()
        require(stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1 and mode.st_size < 500000,
                'non-regular input ' + name)
        require(sha(f.read_bytes()) == digest, 'identity mismatch ' + name)
    for parent in {Path(n).parent for n in expected if Path(n).parent.name == 'patches'}:
        require({f.relative_to(root).as_posix() for f in (root / parent).iterdir()} ==
                {n for n in expected if Path(n).parent == parent}, 'patch set drift ' + str(parent))


def prepare(root):
    require(root.is_absolute() and root == root.resolve(strict=True), 'invalid build root')
    check(root, BEFORE)
    data = dict(NEW)
    raw = (root / EASY).read_bytes()
    for old, new in [(b'PKG_RELEASE:=1\n', b'PKG_RELEASE:=2\n'),
                     (b'\t$(PKG_BUILD_DIR)/build/build-dist.sh ',
                      b'\tEASYRSA_ARCHIVE_ID="$(PKG_HASH)" $(PKG_BUILD_DIR)/build/build-dist.sh ')]:
        require(raw.count(old) == 1, 'unexpected Easy-RSA recipe')
        raw = raw.replace(old, new)
    data[EASY] = raw
    require({k:sha(v) for k,v in data.items()} == AFTER, 'output checksum mismatch')
    for name in NEW:
        require(not os.path.lexists(root / name), 'unexpected patch')
    for name, content in data.items():
        target = root / name
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
            stage = Path(handle.name)
            try:
                handle.write(content)
                handle.flush()
                os.fchmod(handle.fileno(), 0o644)
                os.fsync(handle.fileno())
                handle.close()
                if name == EASY:
                    require(sha(target.read_bytes()) == BEFORE[EASY], 'recipe changed while staging')
                    os.replace(stage, target)
                else:
                    os.link(stage, target)
            finally:
                if stage.exists():
                    stage.unlink()
    check(root, {**BEFORE, **AFTER})
    for name in AFTER:
        require(stat.S_IMODE((root / name).stat().st_mode) == 0o644, 'wrong mode ' + name)
    print('R13_DIAGNOSTICS_OK libtool libevent2 miniupnpd openvpn-easy-rsa-r2')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: prepare-diagnostics.py <disposable OpenWrt root>')
    prepare(Path(sys.argv[1]).absolute())
