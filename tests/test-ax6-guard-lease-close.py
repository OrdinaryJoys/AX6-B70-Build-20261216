#!/usr/bin/env python3
"""Failure stage classification must not let a failed monitor grant or retry."""
import sys
import unittest
from pathlib import Path

lib = Path(__file__).resolve().parents[1] / "tools/guard-net"
sys.path[:0] = [str(lib), str(lib / "procd")]
import lease
from joint_gate import Ready


class LeaseClose(unittest.TestCase):
    def setUp(self):
        tag = "12345678-1234-4234-8234-123456789abc"
        service = Ready(tag, "redirect", 12, 1, 13, 14, 51951, 51952, True, True,
                        2, 3, (4, 5, 6), tuple(range(1, 7)), (1, 2, 3, 4), tag)
        self.row = lease.Instance.from_ready("f"*64, service)
        self.calls = []
        self.fail = ""
        self.now = 0.0
        self.read = self.check = 0

        def observe():
            self.read += 1
            if self.read == self.fail:
                raise RuntimeError("must not propagate")
            return self.row

        def valid(_):
            self.check += 1
            return self.fail != "valid"+str(self.check)

        def publish(action):
            self.calls.append(action)
            return self.fail != "write" or action == lease.CLOSE

        self.health = lease.Health(
            self.row, observe, lambda *_: self.fail != "dns", publish, valid,
            deadline=600, owner=lambda _: True, clock=lambda: self.now)

    def closed(self, phase, expected):
        with self.assertRaises(lease.Closed) as raised:
            self.health.tick()
        self.assertEqual(raised.exception.phase, phase)
        self.assertEqual(str(raised.exception), "closed")
        self.assertTrue(self.health.dead)
        self.assertEqual(self.calls, expected)
        with self.assertRaises(lease.Closed):
            self.health.tick()
        self.assertEqual(self.calls, expected)

    def test_first_round(self):
        for cause, phase in [(1,"preflight"), (2,"post-dns"), (3,"readback"),
                             ("valid1","owner"), ("valid2","revalidate"),
                             ("valid3","readback"), ("write","commit"), ("dns","dns")]:
            with self.subTest(phase=phase):
                self.setUp()
                self.fail = cause
                self.closed(phase, ([lease.OPEN] if phase in ("readback","commit") else [])
                            + [lease.CLOSE])

    def test_renew(self):
        self.assertTrue(self.health.tick())
        self.now += .60
        self.fail = "dns"
        self.closed("dns", [lease.OPEN, lease.CLOSE])

    def test_natural_cutoff(self):
        self.now = 600 - lease.TTL - lease.BUDGET
        self.closed("cutoff", [lease.CLOSE])

    def test_suspended_never_resumes(self):
        self.assertTrue(self.health.tick())
        self.now = 2.0
        self.closed("owner", [lease.OPEN, lease.CLOSE])

    def test_successor_never_closed(self):
        self.assertTrue(self.health.tick())
        self.health.owner = lambda _: False
        with self.assertRaisesRegex(lease.Closed, "ownership unconfirmed"):
            self.health.tick()
        self.assertEqual(self.calls, [lease.OPEN])


    def test_pressure_keeps_headroom_without_moving_due(self):
        for earlier, later in [((.45,.45,.56),(0,0,0)), ((.30,.30,.50),(.18,.18,0))]:
            self.setUp()
            costs = iter(earlier+later)
            def observe():
                self.now += next(costs)
                return self.row
            self.health.observe = observe
            self.assertTrue(self.health.tick())
            self.assertEqual(self.health.due, 2.0)
            self.now += lease.next_delay(self.health.due, self.now)
            self.assertTrue(self.health.tick())
            self.assertEqual(self.calls, [lease.OPEN, lease.RENEW])
        for at, delay in [(0,.55),(.45,.55),(.8,.2),(1,0),(1.46,0),(2,0),(3,0)]:
            self.assertAlmostEqual(lease.next_delay(2.0,at), delay)

    def test_writer_cannot_reuse_expired_deadline(self):
        with self.assertRaises(TimeoutError):
            self.health.publication_timeout()
        self.assertTrue(self.health.tick())
        self.now = 1.70
        def publish(action):
            if action != lease.CLOSE:
                self.now += .45
                self.health.publication_timeout()
            self.calls.append(action)
            return True
        self.health.commit = publish
        self.closed("commit", [lease.OPEN, lease.CLOSE])
        with self.assertRaises(TimeoutError):
            self.health.publication_timeout()

    def test_writer_boundaries(self):
        for start, cost, allow in [(0,.99,True), (0,1,False), (595,.5,False),
                                   (595,.49,True), (12,-.1,False)]:
            self.setUp()
            self.now = start
            def publish(action):
                if action != lease.CLOSE:
                    self.now += cost
                    self.assertEqual(self.health.publication_timeout(), .35)
                self.calls.append(action)
                return True
            self.health.commit = publish
            if allow:
                self.assertTrue(self.health.tick())
                with self.assertRaises(TimeoutError):
                    self.health.publication_timeout()
            else:
                self.closed('commit', [lease.CLOSE])

    def test_allowance_does_not_revive_stale_monitor(self):
        self.assertTrue(self.health.tick())
        self.now = 1.46
        self.now += lease.next_delay(self.health.due, self.now) + .65
        self.closed("owner", [lease.OPEN, lease.CLOSE])


class LocalDNS(unittest.TestCase):
    def response(self, protocol, rr, costs, *, split=False, wrong=False):
        import runtime
        import ipaddress
        from unittest.mock import patch
        import struct
        addr = "198.51.100.9" if rr == 1 else "2001:db8::9"
        site = {"name":"canary.invalid", "a":"198.51.100.9", "aaaa":"2001:db8::9"}
        now = [0.]
        limits = []
        class Buffered:
            def __enter__(self):
                return self
            def __exit__(self,*a):
                pass
            def settimeout(self,value):
                limits.append(value)
            def connect(self,target):
                now[0] += costs[0]
            def send(self,query):
                now[0] += costs[1]
                ip = ipaddress.ip_address(addr).packed
                self.answer = ((b'xx' if wrong else query[:2]) +
                        bytes.fromhex("81800001000100000000")+query[12:]+
                        bytes.fromhex("c00c")+struct.pack("!HHIH",rr,1,1,len(ip))+ip)
                return len(query)
            def sendall(self,query):
                self.send(query[2:])
                self.answer = struct.pack("!H",len(self.answer))+self.answer
            def recv(self,n):
                now[0] += costs[2]
                if split:
                    n = min(n,1)
                b,self.answer = self.answer[:n],self.answer[n:]
                return b
        with patch.object(runtime.socket,"socket",return_value=Buffered()), \
             patch.object(lease,"boottime",side_effect=lambda:now[0]), \
             patch.object(runtime.os,"urandom",return_value=b'QQ'):
            try:
                ok = runtime.probe(site,4 if rr==1 else 6,protocol,rr)
            except TimeoutError:
                ok = False
        self.assertTrue(all(0 < x <= .08 for x in limits))
        self.assertEqual(limits, sorted(limits,reverse=True))
        return ok
    def test_absolute_io_deadline(self):
        for protocol in ("udp","tcp"):
            for rr in (1,28):
                self.assertTrue(self.response(protocol,rr,(.01,.01,.01)))
                self.assertFalse(self.response(protocol,rr,(.05,.05,0)))
                self.assertFalse(self.response(protocol,rr,(0,0,.08)))
                with self.assertRaisesRegex(RuntimeError,"unconfirmed"):
                    self.response(protocol,rr,(0,0,0),wrong=True)
        self.assertTrue(self.response("tcp",28,(.01,.01,.0001),split=True))
        self.assertFalse(self.response("tcp",28,(0,0,.002),split=True))


if __name__ == "__main__":
    unittest.main()
