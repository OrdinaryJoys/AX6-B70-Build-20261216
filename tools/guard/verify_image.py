"""Check a staged AX6 executable against the unpacked ARM64 copy; never execute it."""
import hashlib
import struct
import sys
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError("AX6 guard image mismatch")


def check(binary, builds):
    roots = list(builds.glob("target-*/root-*/usr/sbin/ax6-guard"))
    require(len(roots) == 1)
    for path in [binary, *roots]:
        require(not path.is_symlink() and path.is_file() and 64 <= path.stat().st_size <= 262144)
    data = binary.read_bytes()
    require(roots[0].read_bytes() == data)
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, 183))
    require(b"ax6-guard-1" in data and b"ax6-openclash-update.pub" in data)
    require(b"secrets\x00" in data and b"etc/zerotier/authtoken.secret\x00" in data)
    offset, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and 1 <= count <= 64 and offset + size * count <= len(data))
    loads, interp, dynamic = [], [], []
    stack = relro = now = False
    for i in range(count):
        kind, flags, off, addr, _, length, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset+i*size)
        require(off + length <= len(data))
        if kind == 1:
            require(flags & 3 != 3)
            loads.append((addr, off, length))
        if kind == 3:
            interp.append(data[off:off+length])
        if kind == 0x6474E551:
            require(not flags & 1)
            stack = True
        if kind == 0x6474E552:
            relro = length > 0
        if kind == 2:
            for key, value in struct.iter_unpack("<QQ", data[off:off+length]):
                if key == 0:
                    break
                dynamic.append((key,value))
                if key == 24 or key == 30 and value & 8 or key == 0x6FFFFFFB and value & 1:
                    now = True
    require(stack and relro and now)
    loader = 'ld-musl-aarch64.so.1'
    require(interp == [('/lib/' + loader).encode() + b'\0'])
    require(not any(k in (15, 29) for k, _ in dynamic))
    strings, = [value for k, value in dynamic if k == 5]
    size, = [value for k, value in dynamic if k == 10]
    table, = [off+strings-addr for addr,off,length in loads
              if addr <= strings and strings+size <= addr+length]
    names = []
    for k, index in dynamic:
        if k != 1:
            continue
        require(index < size)
        end = data.index(b'\0', table+index, table+size)
        names.append(data[table+index:end].decode('ascii'))
    require(sorted(names) == ['libc.so', 'libgcc_s.so.1'])
    owners = (binary.parent/'guard-owners.txt').read_text().splitlines()
    libdir = roots[0].parents[2]/'lib'
    for name in [loader, *names]:
        path = libdir/name
        leaf = 'squashfs-root/lib/'+name
        row, = [parts for line in owners if len(parts := line.split()) >= 6 and parts[5] == leaf]
        require(row[1]=='0/0')
        if name == loader:
            require(row[0].startswith('l') and row[6:]==['->','libc.so'])
            require(path.is_symlink() and str(path.readlink())=='libc.so')
            continue
        require(row[0] in ('-rw-r--r--','-rwxr-xr-x') and len(row)==6)
        require(path.is_file() and not path.is_symlink() and 64 <= path.stat().st_size <= 8388608)
        extracted = (binary.parent/('guard-'+name)).read_bytes()
        require(path.read_bytes()==extracted and extracted[:7]==data[:7])
        require(struct.unpack_from('<HH', extracted, 16)==(3,183))
        print('AX6 Runtime', name, hashlib.sha256(extracted).hexdigest())
    print("AX6 guard ARM64 PIE, NX, RELRO, NOW and staged bytes OK", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(64)
    try:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
    except (ValueError, OSError, struct.error):
        raise SystemExit("AX6 guard image rejected")
