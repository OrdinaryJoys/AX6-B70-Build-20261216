"""Public-only, synthetic schema tests. Signature checks run separately in Linux."""
import base64
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
FILE=Path(__file__).with_name('policy.py')
api=runpy.run_path(str(FILE))
propose=api['propose']
parse=api['parse']


def body(n, index=0):
    return base64.b64encode(b'Ed'+bytes([index])*8+bytes([n])*32).decode()


BASE=f'AX6-TRUST-1 {body(0)}\n'.encode()
FIRST=propose(BASE, 'ENROLL','publisher',body(1))[0]


class TestPolicy(unittest.TestCase):
    def test_sequence(self):
        for p in api['PURPOSES']:
            held, cert=propose(FIRST, 'REVOKE',p,'-')
            self.assertIsNone(cert)
            self.assertEqual(parse(held),(3,p))
            current, cert=propose(held,'RECOVER',p,body(2))
            self.assertIn(hashlib.sha256(cert).hexdigest().encode(), current)
            self.assertIn(hashlib.sha256(held).hexdigest().encode(), cert)
            self.assertEqual(parse(current),(4,'active'))
            for subject in api['PURPOSES']:
                if subject!=p:
                    with self.assertRaises(ValueError):
                        propose(held,'RECOVER',subject,body(2))
            with self.assertRaises(ValueError):
                propose(held,'ROTATE','publisher',body(3))
            with self.assertRaises(ValueError):
                parse(current.replace(b' 3 RECOVER',b' 4 RECOVER')[:-3]+b'!\n')

    def test_emergency_capacity(self):
        old=FIRST
        for i in range(2,32):
            old=propose(old,'ROTATE','publisher',body(i))[0]
        with self.assertRaises(ValueError):
            propose(old,'ROTATE','publisher',body(32))
        held=propose(old,'REVOKE','api','-')[0]
        self.assertEqual(parse(held),(33,'api'))
        with self.assertRaises(ValueError):
            propose(held,'RECOVER','api',body(32))

    def test_key_reuse(self):
        for value in [body(0), body(1), body(0,2), body(1,3), 'A'*56, body(2)+'\n', '-']:
            with self.assertRaises(ValueError):
                propose(FIRST,'ROTATE','publisher',value)

    def test_reject_noncanonical(self):
        for v in (b'',b'A'*8193,FIRST[:-1],FIRST+b'\n',FIRST+b'\x00\n',
                  FIRST.replace(b'1 ENROLL',b'01 ENROLL'),FIRST.replace(b' ',b'\t'),
                  FIRST.replace(b'publisher',b'admin'),FIRST.replace(b'ENROLL',b'ROTATE')):
            with self.assertRaises(ValueError):
                parse(v)

    def test_cli(self):
        def call(data,*args):
            return subprocess.run([sys.executable,'-IB',str(FILE),*args],input=data,capture_output=True,timeout=3)
        cmd=['policy','ENROLL','publisher',body(1)]
        self.assertEqual(call(BASE,*cmd).stdout,FIRST)
        for data,args in ((b'FAKE-SECRET\n',cmd),(BASE,['policy','ENROLL','publisher','extra text']),
                          (BASE,cmd+['other']),(BASE,['closure']+cmd[1:]),(BASE,[])):
            r=call(data,*args)
            self.assertNotEqual(r.returncode,0)
            self.assertEqual(r.stdout+r.stderr,b'')


if __name__=='__main__':
    unittest.main()
