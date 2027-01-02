# SPDX-License-Identifier: GPL-2.0-only
"""A restrictive extra table and bounded DNS health callbacks for a trusted owner.

The underlying policy remains authoritative. The timer only removes access.
No automatic restart, credential, shell, packet capture or remote API.
"""
from dataclasses import dataclass
import math
import re
import threading
import time

# Upstream services and LAN proxy/DNS ports close even if userspace disappears.
# IPv6 neighbor discovery, DHCP/NTP keepalive, ZeroTier underlay (still bound
# by ax6_guard_net), and the independent admin path remain available.
def closed_table(wan):
    if (type(wan) is not str or not re.fullmatch('[a-z][a-z0-9_.-]{0,14}', wan)
            or wan == 'lo' or '..' in wan or wan.endswith('.')):
        raise ValueError('uplink')
    return f"""destroy table inet ax6_service_lease
table inet ax6_service_lease {{
 set alive {{ type inet_proto; flags timeout; timeout 3s; }}
 counter stopped {{}}
 chain incoming {{
  type filter hook input priority -16; policy accept;
  iifname "lo" return
  meta l4proto @alive return
  meta l4proto {{ tcp, udp }} th dport {{ 53,7890,7892 }} counter name stopped drop
  iifname "{wan}" udp sport 67 udp dport 68 return
  iifname "{wan}" udp sport 547 udp dport 546 return
  iifname "{wan}" udp sport 123 ct direction reply ct state established return
  iifname "{wan}" udp sport 9993 udp dport 9993 return
  iifname "{wan}" tcp sport 853 ct direction reply ct state established return
  iifname "{wan}" meta l4proto {{ tcp, udp }} counter name stopped drop
 }}
 chain routed {{
  type filter hook forward priority -16; policy accept;
  meta l4proto @alive return
  iifname "{wan}" meta l4proto {{ tcp, udp }} counter name stopped drop
  oifname "{wan}" meta l4proto {{ tcp, udp }} counter name stopped drop
 }}
 chain outgoing {{
  type filter hook output priority -16; policy accept;
  oifname "lo" return
  oifname "{wan}" meta skuid 0 udp sport 68 udp dport 67 return
  oifname "{wan}" meta skuid 0 udp sport 546 udp dport 547 return
  oifname "{wan}" meta skuid 0 udp dport 123 ct direction original return
  oifname "{wan}" meta skuid 123 udp dport 123 ct direction original return
  oifname "{wan}" meta skuid 0 udp sport 9993 udp dport 9993 return
  oifname "{wan}" meta skuid 51952 tcp dport 853 ct direction original return
  meta l4proto @alive return
  meta l4proto {{ tcp, udp }} th sport {{ 53,7890,7892 }} counter name stopped drop
  oifname "{wan}" meta l4proto {{ tcp, udp }} counter name stopped drop
 }}
}}
""".encode('ascii')


CLOSE=b'flush set inet ax6_service_lease alive\n'
INSERT=b'add element inet ax6_service_lease alive { tcp timeout 3s, udp timeout 3s }\n'

OPEN=CLOSE+INSERT
# One transaction. A timer already absent in the kernel must NOT be re-added.
RENEW=b'delete element inet ax6_service_lease alive { tcp, udp }\n'+INSERT


@dataclass(frozen=True)
class Instance:
    # IDs and process start ticks must come from the supervisor, not the model.
    policy: str
    tag: str
    processes: tuple

    # The initial authorization must use the exact service readback checked
    # before joint() opens the gate, never a new baseline on every refresh.
    service: object = None

    @classmethod
    def from_ready(cls, policy, observed):
        from joint_gate import Ready
        if type(observed) is not Ready:
            raise ValueError('missing service')
        pids = (observed.core_pid, observed.watchdog_pid, observed.dns_pid)
        if type(observed.starts) is not tuple or len(observed.starts) != 3:
            raise ValueError('missing ticks')
        row = cls(policy, observed.tag, tuple(n for pair in zip(pids, observed.starts)
                                              for n in pair), observed)
        if not row.valid():
            raise ValueError('incomplete identity')
        return row

    def valid(self):
        from joint_gate import _check, Ready, JointHold
        record = self.service
        if not (type(self.policy) is str and re.fullmatch('[a-f0-9]{64}', self.policy)
                and type(self.tag) is str and re.fullmatch(
                    '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', self.tag)
                and type(self.processes) is tuple and len(self.processes)==6
                and all(type(n) is int and n>0 for n in self.processes)
                and type(record) is Ready and type(record.mode) is str
                and record.mode in ('proxy', 'redirect')):
            return False
        try:
            _check(record, self.tag, record.mode)
        except JointHold:
            return False
        return (self.processes[::2] == (record.core_pid, record.watchdog_pid, record.dns_pid)
                and self.processes[1::2] == record.starts)


class Closed(RuntimeError):
    """No automatic reopening. Reconcile and re-authorize a fresh joint run."""


def boottime():
    if hasattr(time,'CLOCK_BOOTTIME'):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


# Reserve the full kernel lifetime plus the entire tick budget. The
# trusted executor must enforce this bound even if its caller disappears.
TTL=3.0
BUDGET=1.5
RENEW_INTERVAL=2.0
POLL_DELAY=0.55
CHECK_BUDGET=1.0


def next_delay(due, now):
    # The previous tick, collector shutdown and file checks spend part
    # of the same two seconds. Keep the normal cadence on fast ticks.
    # Never change due or authorize a tick which wakes up too late.
    return min(POLL_DELAY, max(0.0, due - now - CHECK_BUDGET))


class Health:
    """One supervisor per site. Its external exclusive lock spans all writers.

    observe must check the full rules, UIDs, child identities and current tag.
    probe must return literal True for an independently validated DNS answer.
    commit receives only CLOSE, OPEN or RENEW, and must atomically apply and read back.
    deadline is the immutable approval cutoff in the same boot clock domain.
    owner checks the current supervisor generation under the external lock,
    independent of child health. A stale monitor must never close a successor.
    """
    def __init__(self, instance, observe, probe, commit, valid, *, deadline, owner, clock=boottime):
        if (type(deadline) not in (float,int) or not 0<deadline<math.inf
                or not callable(owner)):
            raise ValueError('approval cutoff or owner')
        self.deadline=deadline
        self.owner=owner
        if type(instance) is not Instance or not instance.valid():
            raise ValueError('identity')
        self.expected=instance
        self.observe=observe
        self.probe=probe
        self.commit=commit
        self.valid=valid
        self.clock=clock
        self.lock=threading.Lock()
        self.dead=False
        self.due=None
        self._publication=None

    def publication_timeout(self):
        # Called by the sole writer, after all waitable preparations and
        # immediately before starting nft. CLOSE must never depend on it.
        if self.dead or self._publication is None:
            raise TimeoutError
        checked, start = self._publication
        now = self.clock()
        if not checked <= now < min(start+CHECK_BUDGET, self.deadline-TTL-BUDGET):
            raise TimeoutError
        end = min(start+BUDGET, self.deadline-TTL)
        if self.due is not None:
            end = min(end, self.due)
        if now >= end:
            raise TimeoutError
        return min(.35, end-now)

    def _same(self, current):
        # Dataclass equality alone permits True to compare equal to 1.
        return type(current) is Instance and current.valid() and current == self.expected

    def _owned(self):
        try:
            return self.owner(self.expected) is True
        except Exception:
            return False

    def _stop(self, phase="cancel"):
        self.dead=True
        if not self._owned():
            raise Closed('ownership unconfirmed')
        try:
            if self.commit(CLOSE) is not True:
                raise Closed('close unconfirmed')
        except Exception:
            raise Closed('close unconfirmed') from None
        # Report only fixed labels and only *after* the barrier was closed.
        # No filenames, addresses, DNS answers or underlying error text.
        exc = Closed('closed')
        exc.phase = phase
        raise exc

    def cancel(self):
        with self.lock:
            self._stop()

    def tick(self):
        with self.lock:
            if self.dead:
                raise Closed('reauthorization required')
            phase = 'owner'
            try:
                start=self.clock()
                if start >= self.deadline-TTL-BUDGET:
                    phase = 'cutoff'
                if (not self._owned() or not 0<=start<self.deadline-TTL-BUDGET
                        or self.valid(self.expected) is not True
                        or (self.due is not None and start>=self.due)):
                    raise TimeoutError
                phase = 'preflight'
                first=self.observe()
                if not self._same(first):
                    raise ValueError
                # Two full rounds before the first grant. Each refresh covers
                # both address families, both transports and both record types.
                phase = 'dns'
                for _ in range(2 if self.due is None else 1):
                    for family in (4,6):
                        for transport in ('udp','tcp'):
                            for rr in (1,28):
                                if self.probe(family,transport,rr) is not True:
                                    raise ValueError
                phase = 'post-dns'
                last=self.observe()
                now=self.clock()
                if (not self._same(last) or not 0<=now-start<CHECK_BUDGET
                        or (self.due is not None and now>=self.due)):
                    raise TimeoutError
                phase = 'revalidate'
                if self.valid(self.expected) is not True or not self._owned():
                    raise ValueError
                # Callbacks may themselves consume the remaining authorization.
                check=self.clock()
                if (not now<=check<start+CHECK_BUDGET or not check<self.deadline-TTL-BUDGET
                        or (self.due is not None and check>=self.due)):
                    raise TimeoutError
                phase = 'commit'
                self._publication = (check, start)
                try:
                    if self.commit(OPEN if self.due is None else RENEW) is not True:
                        raise ValueError
                finally:
                    self._publication = None
                end=self.clock()
                if (not check<=end<start+BUDGET or not end<self.deadline-TTL
                        or (self.due is not None and end>=self.due)):
                    raise TimeoutError
                # Conservative userspace deadline before kernel expiry.
                check=end
                phase = 'readback'
                final=self.observe()
                if not self._owned() or not self._same(final) or self.valid(final) is not True:
                    raise ValueError
                end=self.clock()
                if (not check<=end<start+BUDGET or not end<self.deadline-TTL
                        or (self.due is not None and end>=self.due)):
                    raise TimeoutError
                self.due=start+RENEW_INTERVAL
                return True
            except Exception:
                self._stop(phase)
