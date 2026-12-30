# SPDX-License-Identifier: GPL-2.0-only
"""Short, signed controller observations for an already approved roster.

Only the exclusive monitor publishes a challenge. An independent broker may
atomically deliver the two detached signatures in its private runtime folder.
No credential, endpoint, controller RPC, grant or signing operation lives here.
An observation alone cannot open a lease or extend its parent approval.
"""
import os
import time
from . import zt_dynamic as z
from . import clearance, renewal
import lease

LIFETIME_MS = 8500
REFRESH_MS = 1350
ANSWER_MS = 2400
RESERVE_MS = int(1000 * (lease.TTL + lease.BUDGET))


def _now():
    return int(lease.boottime()*1000)


class Watch:
    def __init__(self, rt, owner, approval, ticket):
        self.cutoff_ms = ticket["deadline"] * 1000
        self.rt = rt
        self.owner = owner
        rt.check_dir(rt.RUN)
        self.query = rt.RUN / 'roster.challenge'
        self.answer = rt.RUN / 'roster.answer'
        raw = z.read_file(rt.TRUST / 'denials' / 'pending')
        rows = z.decode(raw)['members']
        local = z.gateway(rows)
        spec = rt.read(rt.TRUST / 'roster.json', 32768)
        self.view = (z.encode([rt.digest(spec), rt.digest(raw)]),
                     z._device(z.decode(spec)['device']),
                     dict(v4=local['v4'], v6=local['v6']))
        # Bind the projection before asking any authority to sign a challenge.
        rt.require(clearance._denials(rt, full=False, view=self.view) == ticket['pending'])
        self.pins = clearance._keys(rt)[:2]
        rt.require([rt.digest(v) for v in self.pins] == ticket['keys'][:2])
        self.binding = dict(
            purpose='ax6-roster-watch-1',
            request=approval,
            owner=owner,
            receipt=ticket['receipt'],
            pending=ticket['pending'],
            members=rt.digest(z.encode(rows)),
        )
        self.challenge = None
        self.issued = self.deadline = None

    def valid(self):
        # Never replace an expired response, including after monitor suspension.
        return self.deadline is not None and self.issued <= _now() < self.deadline - RESERVE_MS

    def _publish(self):
        rt = self.rt
        rt.check_dir(rt.RUN)
        rt.require(self.challenge is None and rt.epoch()==self.owner)
        self.answer.unlink(missing_ok=True)
        now = _now()
        rt.require(now+RESERVE_MS < self.cutoff_ms)
        self.challenge = dict(self.binding, challenge=os.urandom(32).hex(),
                              issued_ms=now, until_ms=now+LIFETIME_MS)
        z.write_file(self.query, z.encode(self.challenge))

    def _read(self):
        rt = self.rt
        c = self.challenge
        rt.require(c['issued_ms'] <= _now() < c['issued_ms']+ANSWER_MS)
        proof = z.read_file(self.answer)
        if proof is None:
            return False
        rt.require(len(proof)<=2048 and proof==z.encode(z.decode(proof)))
        body = z.encode(dict(c, unchanged=True, complete=True, assignment_locked=True))
        # Admission must pass both implementations. A refresh never changes
        # pinned keys, membership, parent ticket, epoch or challenge scope.
        if self.deadline is None:
            clearance._check(rt, self.pins, body, proof)
        else:
            rt.require(self.valid())
        rt.require(renewal.confirm(self.pins, body, z.decode(proof)))
        rt.require(self.deadline is None or self.valid())
        rt.require(c['issued_ms'] <= _now() < c['issued_ms']+ANSWER_MS and rt.epoch()==self.owner)
        self.issued = c['issued_ms']
        self.deadline = c['until_ms']
        self.challenge = None
        return True

    def advance(self):
        """Initial wait only when closed. Refresh never waits for an absent peer."""
        rt = self.rt
        if self.deadline is None:
            self._publish()
            while not self._read():
                rt.require(rt.epoch()==self.owner)
                time.sleep(.04)
        else:
            rt.require(self.valid())
            if self.challenge is not None:
                self._read()
            if self.challenge is None and _now()>=self.issued+REFRESH_MS:
                self._publish()
        rt.require(self.valid())
