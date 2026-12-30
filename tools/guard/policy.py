"""Offline public policy compiler. No key storage, signing, filesystem paths or subprocesses."""
import base64
import hashlib
import re
import sys

PURPOSES = ('publisher', 'admin', 'ssh', 'wifi', 'zerotier', 'https', 'api')
SHA = re.compile('[0-9a-f]{64}')
MAX_STEPS = 32


def require(value):
    if not value:
        raise ValueError('invalid public policy')


def key(body):
    require(re.fullmatch('[A-Za-z0-9+/]{56}', body))
    raw = base64.b64decode(body, validate=True)
    require(len(raw) == 42 and raw[:2] == b'Ed')
    return raw[10:]


def closure(previous, purpose, body):
    """Canonical attestation template. A witness must verify each statement before signing."""
    require(purpose in PURPOSES)
    key(body)
    return (f'AX6-CLOSURE-1 {purpose} {hashlib.sha256(previous).hexdigest()} {body} '
            'OLD-DENIED SESSIONS-REVOKED REPLACEMENT-VERIFIED RECOVERY-TESTED\n').encode('ascii')


def parse(data):
    require(0 < len(data) <= 8192 and data.endswith(b'\n'))
    lines = data.decode('ascii')[:-1].split('\n')
    require(1 <= len(lines) <= MAX_STEPS + 1)
    schema, bootstrap = lines[0].split(' ')
    require(schema == 'AX6-TRUST-1')
    seen = {key(bootstrap)}
    state = 'empty'
    prefix = (lines[0] + '\n').encode('ascii')
    for i, line in enumerate(lines[1:], 1):
        number, verb, purpose, body, evidence = line.split(' ')
        require(number == str(i) and purpose in PURPOSES)
        require(i < MAX_STEPS or verb == 'REVOKE')
        if verb == 'REVOKE':
            require(state == 'active' and body == evidence == '-')
            state = purpose
        else:
            if verb == 'RECOVER':
                require(state == purpose and SHA.fullmatch(evidence))
                require(hashlib.sha256(closure(prefix, purpose, body)).hexdigest() == evidence)
            else:
                require((verb, state) in [('ENROLL', 'empty'), ('ROTATE', 'active')])
                require(purpose == 'publisher' and evidence == '-')
            identity = key(body)
            require(identity not in seen)
            seen.add(identity)
            state = 'active'
        prefix += (line + '\n').encode('ascii')
    return len(lines), state


def propose(previous, verb, purpose, body):
    i, state = parse(previous)
    require(i <= MAX_STEPS and purpose in PURPOSES and verb in ('ENROLL','ROTATE','REVOKE','RECOVER'))
    require('\n' not in body and len(body) <= 56)
    proof = '-'
    attestation = None
    if verb == 'RECOVER':
        require(state == purpose)
        attestation = closure(previous, purpose, body)
        proof = hashlib.sha256(attestation).hexdigest()
    data = previous + f'{i} {verb} {purpose} {body} {proof}\n'.encode('ascii')
    parse(data)
    return data, attestation


def main(args):
    if len(args) != 4 or args[0] not in ('policy', 'closure'):
        return 64
    try:
        data, attestation = propose(sys.stdin.buffer.read(8193), *args[1:])
        output = data if args[0] == 'policy' else attestation
        require(output)
    except (ValueError, OSError):
        return 65
    sys.stdout.buffer.write(output)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
