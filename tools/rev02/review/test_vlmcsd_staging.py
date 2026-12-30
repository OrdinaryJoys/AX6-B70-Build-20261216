"""Detached feed proposal and shell tests. No target service or UCI is run."""
from pathlib import Path as P
import argparse
import difflib
import hashlib
import json
import subprocess as sp
import tempfile


def main():
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    parser = argparse.ArgumentParser(description='Test the proposed staging guard against a pinned packages checkout without changing it.')
    parser.add_argument('packages', type=P, help='locked packages feed directory')
    parser.add_argument('--diff', action='store_true', help='emit the proposed patch after testing it')
    args = parser.parse_args()
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    name = 'net/vlmcsd/files/vlmcsd.init'
    old = (args.packages / name).read_bytes()
    assert sha(old) == '59929fcb7067666bf681d43f12248913a55d865beee8b670e4284166f0f3f9d2'
    s = old.decode()
    i = s.index('DNSMASQ_UCI_CONFIG=')
    j = s.index('\n\nstart_service()')
    new = s[:i] + '# Enable/disable under an offline root only needs START and the service functions.\nif [ -z "${IPKG_INSTROOT:-}" ]; then\n' + ''.join(('\t' + l + '\n' for l in s[i:j].splitlines())) + 'fi' + s[j:]
    assert new[new.index('start_service()'):] == s[s.index('start_service()'):]
    diff = ''.join(difflib.unified_diff(s.splitlines(True), new.splitlines(True), 'a/' + name, 'b/' + name))
    assert sha(new.encode()) == 'f9754742967ba17934891cfdf3e53857a9353629842086a1f734b5d7d169a677'
    with tempfile.TemporaryDirectory() as tmp:
        patch = P(tmp) / 'proposal.patch'
        patch.write_text(diff)
        p = P(tmp) / name
        p.parent.mkdir(parents=True)
        p.write_bytes(old)
        def sh(*cmd):
            sp.run(cmd, cwd=tmp, check=True, capture_output=True)
        sh('patch', '-f', '-F0', '-p1', '-i', str(patch))
        assert p.read_text() == new
        total = 0
        for exe in ['/bin/sh', '/bin/bash']:
            for value in ['/build/root', '/build/root two', '']:
                for (text, expected) in [(s, 1), (new, int(not value))]:
                    p.write_text(text)
                    proc = sp.run([exe, '-c', 'uci() { echo QUERY >&2; }\n. "$1"\ntest "$START" = 99 && test "$USE_PROCD" = 1 && type start_service >/dev/null && type stop_service >/dev/null\n', 'test', str(p)], env=dict(PATH='/usr/bin:/bin', IPKG_INSTROOT=value), capture_output=True, check=True, cwd=tmp)
                    assert proc.stderr == b'QUERY\n' * expected
                    total += 1
        sh('patch', '-R', '-f', '-F0', '-p1', '-i', str(patch))
        assert p.read_bytes() == old
        if args.diff:
            print(diff, end='')
        else:
            print(json.dumps(dict(before=sha(old), after=sha(new.encode()), tests=total, in_firmware=False, feed_release_changed=False, requires_future_release_and_full_build=True), indent=2))


if __name__ == "__main__":
    main()
