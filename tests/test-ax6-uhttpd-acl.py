#!/usr/bin/env python3
"""Assert the exact upstream ACL after applying to the archived feed input."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

helper = Path(__file__).resolve().parents[1]/'.github/scripts/ax6-uhttpd-acl.py'
with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)/'test.json'
    old = Path(sys.argv[1]).read_bytes()
    def run(mode, expected):
        p = subprocess.run([sys.executable, helper, mode, path], capture_output=True)
        if p.returncode != expected:
            raise SystemExit(f'{mode}: {p.returncode}, expected {expected}, {p.stderr}')
    path.write_bytes(old)
    path.chmod(0o644)
    run('check', 1)
    run('apply', 0)
    new = path.read_bytes()
    run('check', 0)
    run('apply', 0)
    assert path.read_bytes() == new and path.stat().st_mode & 0o777 == 0o644
    obj = json.loads(old)
    del obj['luci-app-uhttpd']['read']['file']['/*']
    assert json.loads(new) == obj
    for bad in (b'', old + b'\n', new.replace(b'"uci"', b'"unknown"'), new + new):
        path.write_bytes(bad)
        run('apply', 1)
        assert path.read_bytes() == bad
    path.unlink()
    source = path.parent/'source'
    source.write_bytes(old)
    path.symlink_to(source)
    run('apply', 1)
    assert source.read_bytes() == old
    print('U-18 PASS: exact postimage, idempotence, mode, five refusal controls')
