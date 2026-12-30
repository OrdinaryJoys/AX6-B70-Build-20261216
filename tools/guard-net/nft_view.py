# SPDX-License-Identifier: GPL-2.0-only
"""Exact readback of a previously validated static nft JSON layout.

Never skip a kernel dump. Only volatile unsigned packet/byte counts and
the four remaining lease lifetimes are variable on the renewal path.
No network namespace, name, command or approval is inferred from a dump.
"""
import json
import re
try:
    from _sha2 import sha256
except ImportError:
    from hashlib import sha256

_GAP='\\0ax6-unsigned-value'
_SLOT=json.dumps(_GAP).encode()
_UNSIGNED=re.compile(rb'(?:0|[1-9][0-9]{0,19})')


# A large static span should not pin a full copy of a foreign rule set in
# the resident process. Keep its exact length and SHA-256, using read-only
# views both during enrollment and every subsequent comparison.
def _parts(raw):
    view=memoryview(raw)
    start=0
    while True:
        at=raw.find(_SLOT,start)
        end=len(raw) if at<0 else at
        n=end-start
        if n>4096:
            yield n,sha256(view[start:end]).digest()
        else:
            yield bytes(view[start:end])
        if at<0:
            return
        start=at+len(_SLOT)


def identical(blob,parts,expiry=()):
    if type(blob) is not bytes or not blob or len(blob)>8*1024*1024:
        return False
    pos=0
    for i,part in enumerate(parts):
        if i:
            token=_UNSIGNED.match(blob,pos)
            if not token or int(token[0])>0xffffffffffffffff:
                return False
            if i in expiry and token[0] not in (b'1',b'2',b'3'):
                return False
            pos=token.end()
        if type(part) is tuple:
            length,signature=part
            end=pos+length
            if end>len(blob) or sha256(memoryview(blob)[pos:end]).digest()!=signature:
                return False
            pos=end
        else:
            if not blob.startswith(part,pos):
                return False
            pos+=len(part)
    return pos==len(blob)


class Renewals:
    """One owner and one pinned policy only. No contexts or live data kept."""
    def __init__(self):
        self.reference=None
        self.tried=False

    def verify(self,blob):
        if self.reference:
            expected,parts,expiry=self.reference
            if identical(blob,parts,expiry):
                return expected
        return None

    def layout(self,blob,data,lease,uid):
        # Reuse the parsed tree exactly once. Restore every value before
        # canonical validation. Only a validated static policy may bind
        # the resulting layout; formatting mismatches stay on the slow path.
        if self.tried:
            return None
        self.tried=True
        if len(blob)>2*1024*1024:
            return None
        pending=[]
        try:
            return self._layout(blob,data,lease,uid,pending)
        finally:
            for obj,key,value in pending:
                obj[key]=value

    def _layout(self,blob,data,lease,uid,pending):
        count=0
        expiries=set()
        timers=set()
        def counter(obj):
            nonlocal count
            for field in ('bytes','packets'):
                if type(obj.get(field)) is int:
                    pending.append((obj,field,obj[field]))
                    obj[field]=_GAP
                    count+=1
        # On large ASCII dumps, materialize only rows containing accounting
        # or lease data. Each offset comes from the JSON decoder, never from
        # a delimiter search. Complete byte matching remains mandatory.
        ranges=data if type(data) is list else None
        if ranges is not None:
            if not blob.isascii() or not 2<=len(ranges)<=256:
                return None
            rows=[json.loads(blob[start:end]) for start,end in ranges]
        else:
            rows=data['nftables']
        for row in rows:
            if count>8192:
                return
            (kind,v),=row.items()
            if kind=='counter':
                counter(v)
            elif kind=='rule':
                for expr in v['expr']:
                    if count>8192:
                        return
                    if type(expr.get('counter')) is dict:
                        counter(expr['counter'])
            elif (kind=='set' and v['family']=='inet' and
                  v['table'] in (lease,uid) and v['name']=='alive'):
                if len(v.get('elem',()))!=2:
                    return
                for entry in v['elem']:
                    element=entry['elem']
                    if type(element.get('expires')) is not int:
                        return
                    timers.add((v['table'],element['val']))
                    pending.append((element,'expires',element['expires']))
                    element['expires']=_GAP
                    count+=1
                    expiries.add(count)
        if count>8192 or len(expiries)!=4 or timers!={(k,p) for k in
                (lease,uid) for p in ('tcp','udp')}:
            return
        if ranges is None:
            raw=json.dumps(data,check_circular=False).encode()+b'\n'
        else:
            source=memoryview(blob)
            raw=bytearray()
            last=0
            for (start,end),row in zip(ranges,rows):
                if not last<=start<end<=len(blob):
                    return
                raw.extend(source[last:start])
                raw.extend(json.dumps(row,check_circular=False).encode())
                last=end
            raw.extend(source[last:])
        if raw.count(_SLOT)!=count:
            return None
        parts=tuple(_parts(raw))
        if len(parts)==count+1 and identical(blob,parts,expiries):
            return parts,frozenset(expiries)
def records(raw, ranges=None):
    """Complete array from the pinned CLI. Use the standard decoder on each row."""
    text = raw.decode("utf-8")
    prefix = '{"nftables": ['
    if not text.startswith(prefix) or not text.endswith("]}\n"):
        raise ValueError("unrecognized format")
    pos = len(prefix)
    end = len(text) - 3
    decode = json.JSONDecoder().raw_decode
    while True:
        start = pos
        row, pos = decode(text, pos)
        if type(row) is not dict:
            raise ValueError("row shape")
        if ranges is not None and len(ranges) <= 256:
            ((kind, obj),) = row.items()
            if (
                kind == "counter"
                or kind == "set"
                and obj.get("name") == "alive"
                or kind == "rule"
                and any(type(t.get("counter")) is dict for t in obj["expr"])
            ):
                ranges.append((start, pos))
        yield row
        if pos == end:
            return
        if not text.startswith(", ", pos):
            raise ValueError("row separator")
        pos += 2


def fingerprint(rows, mode):
    """Preserve byte order, sort_keys, separators and final LF of encode(rows)."""
    done = False
    h = sha256()

    def visit():
        nonlocal done
        batch = []
        first = True

        def append():
            nonlocal first
            if not first:
                h.update(b",")
            first = False
            h.update(json.dumps(batch, sort_keys=True, separators=(",", ":")).encode()[1:-1])
            batch.clear()

        h.update(b"[")
        for row in rows:
            batch.append(row)
            yield row
            if len(batch) == 64:
                append()
        if batch:
            append()
        h.update(b"]\n")
        done = True

    if mode is not None:
        import ingress

        ingress.coherent(visit(), mode)
    else:
        for _ in visit():
            pass
    if not done:
        raise ValueError("incomplete policy")
    return h.hexdigest()
