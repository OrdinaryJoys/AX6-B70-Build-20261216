# SPDX-License-Identifier: GPL-2.0-only
"""Single-use, lab-only drain of a registered dual-stack TCP/SNAT inventory.

No shell, kernel, controller or device I/O. All callbacks are trusted, bounded
adapters, never a protocol for client input. Only OrderedSession's expiring
model status is available. Keep the deny barrier and pending journal on every
exit. The currently inspected ECM has no end-to-end hardware receipt API.
"""
from dataclasses import dataclass
import ipaddress
import secrets

if __package__:
    from .ordered import OrderedSession, Sample, clock_ns
    from .revocation import Destroy, positive, require
else:
    from ordered import OrderedSession, Sample, clock_ns
    from revocation import Destroy, positive, require


@dataclass(frozen=True)
class Request:
    """Send record. Ticket and nonce are local, NOT fields echoed by firmware."""
    ticket: tuple   # attempt, firmware generation, ECM serial, IP version, digest
    nonce: bytes
    started: int
    scope: tuple    # trusted namespace cookie, conntrack zone (only zero here)
    mapping: object  # registered Mapping, including both SNAT endpoint and CTA_ID
    wire: tuple      # normalized family, protocol, FROM address/port, return address/port


@dataclass(frozen=True)
class Observation:
    """Normalized producer sample; ticket nonce must be bound at send, not at read."""
    challenge: bytes
    nonce: bytes
    source: bytes
    scope: tuple
    firmware: int
    serial: int
    wire: tuple
    sampled_ns: int
    event: str
    detail: tuple


def _same(actual, expected):
    return (type(actual) is tuple and len(actual) == len(expected)
            and all(type(a) is type(e) and a == e for a, e in zip(actual, expected)))


def _source(value):
    return type(value) is bytes and len(value) == 32 and any(value)


def _address(raw, family):
    require(type(raw) is bytes and 0 < len(raw) <= 45 and b'%' not in raw, 'address')
    value = ipaddress.ip_address(raw.decode('ascii'))
    require(value.version == family and not (value.is_unspecified or value.is_loopback
            or value.is_multicast or value.is_link_local) and str(value).encode() == raw, 'route')
    return str(value)


def _wire(route, mapping):
    af, _, _, src, _, dst, protocol, dport, zone = route
    require(_same((protocol, dport, zone), ('tcp', 8443, 0)), 'unsupported route')
    _address(mapping.translated_ip.encode('ascii'), af)
    # This model has no DNAT. IPv4 TO_NAT and IPv6 TO therefore both denote
    # the service; the translated SOURCE is never the return destination here.
    return af, 6, _address(src, af), mapping.flow.sport, _address(dst, af), dport


def drain(session, scope, sources, *, generation, register, erase, remaining,
          replies, residency, endpoints, confirm):
    """Continue an OrderedSession immediately after inventory, under the writer lock.

    generation() returns (namespace cookie, zone, firmware generation). sources
    are three independently authenticated producer IDs (callback, residency,
    endpoints). register(token, keys) arms all observations. erase(request) must
    compare the exact original and reply tuples and CTA_ID before deletion,
    bind the per-flow nonce before submission, and reject ambiguous matches.
    remaining() returns a complete software inventory or raises on uncertainty.
    Each reader(challenge, requests) returns a complete tuple of Observation.
    The ACK source must correlate the actual pending ECM callback, not a TX
    result, conntrack ACK, notification or counter. Endpoint detail records
    old request, old reply, new call delivery and a successful live control.
    confirm(nonce) must recheck the barrier, inventory and member as in R9.
    The caller must enforce the external generation anchor and deadlines.
    Success returns None. No hardware or authorization verdict is issued.
    """
    require(type(session) is OrderedSession, 'ordered session required')
    jobs = {}
    keys = {}
    flows = []
    epoch = None

    def live(*, collecting=False):
        require(_same(generation(), epoch), 'namespace or firmware changed')
        session._live(collecting=collecting)

    def arm(token, tickets):
        nonlocal epoch
        require(type(scope) is tuple and len(scope) == 2 and positive(scope[0])
                and _same(scope, (scope[0], 0)), 'scope')
        require(type(sources) is tuple and len(sources) == 3
                and all(map(_source, sources)) and len(set(sources)) == 3, 'observer separation')
        epoch = scope + (tickets[0][1],)
        live()
        keys.update((key[2], key) for key in tickets)
        require(len(keys) == len(tickets), 'serial collision')
        require(register(token, tickets) is True, 'observer not armed')
        live()
        return True

    session.arm(arm)
    # Pinned R9 implementation. Do not accept a second, unbound caller inventory.
    mappings = session._s._seen
    routes = {route[0]: route for route in session.routes}

    def software(_nonce):
        planned = tuple((m, _wire(routes[m.flow.family], m)) for m in mappings)
        require(len(planned) == len(keys) and len({w for _, w in planned}) == len(keys),
                'ambiguous flow inventory')
        for mapping, wire in planned:
            live(collecting=True)
            serial = mapping.serial
            ticket = keys[serial]
            require(ticket[3] == mapping.flow.family and serial not in jobs, 'serial binding')
            nonce = secrets.token_bytes(32)
            request = Request(ticket, nonce, clock_ns(), scope, mapping, wire)
            jobs[serial] = request
            require(erase(request) is True, 'exact software removal unconfirmed')
        live(collecting=True)
        rest = remaining()
        require(type(rest) is tuple and not rest, 'residual software flows')
        return mappings, rest, True

    session.advance('drained', software)
    requests = tuple(jobs.values())

    def collect(label, source, reader, expected, challenge):
        final_pass = label == 'ABSENT' and bool(flows)
        live(collecting=final_pass)
        start = clock_ns()
        rows = reader(challenge, requests)
        end = clock_ns()
        live(collecting=final_pass)
        require(type(rows) is tuple and len(rows) == len(jobs), 'incomplete observations')
        seen = set()
        batch = []
        for row in rows:
            require(type(row) is Observation and positive(row.serial)
                    and row.serial in jobs and row.serial not in seen, 'unknown or duplicate flow')
            job = jobs[row.serial]
            earliest = job.started if label == 'ACK' else start
            require(type(row.challenge) is bytes and row.challenge == challenge
                    and type(row.nonce) is bytes and row.nonce == job.nonce
                    and type(row.source) is bytes and row.source == source
                    and _same(row.scope, scope) and _same(row.wire, job.wire)
                    and positive(row.firmware) and row.firmware == job.ticket[1]
                    and positive(row.sampled_ns) and earliest <= row.sampled_ns <= end
                    and type(row.event) is str and row.event == label
                    and _same(row.detail, expected), 'uncorrelated observation')
            seen.add(row.serial)
            batch.append(Sample(challenge, row.sampled_ns, Destroy(*job.ticket, label), True))
            if label == 'STOPPED':
                flows.append((job.mapping.flow,) + row.detail[:3])
        return tuple(batch)

    def receive(label, index, reader, expected):
        session.receive(label, lambda token, _: collect(label, sources[index], reader, expected, token))

    receive('ACK', 0, replies, ('DESTROY_RULE', 'DECEL_PENDING', 'ACK'))
    receive('ABSENT', 1, residency, (False,))  # resident=False, never inferred from CT
    receive('STOPPED', 2, endpoints, (False, False, False, True))
    session.advance('observed', lambda _: tuple(flows))

    def final(nonce):
        # Catch late reappearance after the endpoint probe, including serial reuse.
        collect('ABSENT', sources[1], residency, (False,), secrets.token_bytes(32))
        rest = remaining()
        require(type(rest) is tuple and not rest, 'software flow reappeared')
        receipt = confirm(nonce)
        live(collecting=True)
        return receipt

    session.advance('confirm', final)
