"""Synthetic harness. No sockets, production data, service identities or callbacks."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import tempfile
import threading
import time

if not __debug__:
    raise SystemExit("Assertions required")
source = Path(__file__).with_name('endpoint_gate.py')
spec = importlib.util.spec_from_file_location('endpoint_gate', source)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
blob = b'FICTITIOUS_TEST_CONTENT'
restricted = b'R' * len(blob)
agent = b'SYNTHETIC_INSTRUCTION'
paste = b'SYNTHETIC_CLIPBOARD'
risky = b'TEST_KEY_MODEL_NO_REAL_SECRET'
warnings = b'SYNTHETIC_ERROR_PRIVATE'
upload_route = ('upload', 'team')
seen = []


def capture(action):
    def channel(data):
        assert type(data) is bytes
        seen.append((action, data))
        return True
    return channel


def sinks():
    return {upload_route: capture('home'), ('agent', 'helper'): capture('agent'),
            ('paste', 'editor'): capture('paste')}


def row(data=blob, name='doc', label='work', route=upload_route):
    return g.Record(name, label, *route, len(data), hashlib.sha256(data).digest())


entries = (row(), row(paste, 'snippet', 'public', ('paste', 'editor')),
           row(agent, 'question', 'public', ('agent', 'helper')),
           row(restricted, 'restricted', 'restricted'), row(risky, 'credential', 'credential'),
           row(b'unknown', 'unknown', 'unknown'),
           row(b'work-paste', 'private', 'work', ('paste', 'editor')),
           row(b'work-prompt', 'privateagent', 'work', ('agent', 'helper')))
checks = []
performance = []


def checked(label):
    assert label not in checks
    checks.append(label)


def setup(router=None):
    broker = g.Broker(router or sinks())
    assert broker.install(1, entries)
    return broker


def check_records():
    b = g.Broker(sinks())
    assert b.issue('doc') is None and b.freeze()
    checked('cold-closed')
    bad = {
        'missing': (), 'duplicate': (row(), row()), 'aliases': (row(), row(name='other',label='restricted')),
        'oversize': (row()._replace(size=4*1024*1024+1),), 'digest': (row()._replace(digest=b'x'),),
        'route': (row()._replace(destination='unregistered'),),
        'wildcard': (row()._replace(destination='*'),), 'null': (None,),
        'label': (row()._replace(label='PUBLIC'),), 'action': (row()._replace(action='url'),),
        'path': (row()._replace(alias='../local'),), 'line': (row()._replace(alias='doc\n'),),
        'size': (row()._replace(size=True),), 'raw': {'label':'public'},
        'many': (row(),) * 257, 'clipboard-limit': (entries[1]._replace(size=131073),),
    }
    epoch = 1
    for name, invalid in bad.items():
        assert b.install(epoch, entries)
        pending = b.issue('snippet')
        assert not b.install(epoch+1, invalid)
        assert b.issue('snippet') is None
        assert b.buffer(pending, paste) == 'DENY'
        assert not b.install(epoch+1, entries)
        checked('bad-'+name)
        epoch += 2
    assert not b.install(True, entries)
    assert not b.install(2**63, entries)
    checked('generation-bounds')
    for invalid in (None, {}, {('*','*'):capture('other')}, {upload_route:'not a function'}):
        try:
            g.Broker(invalid)
        except ValueError as err:
            assert str(err)=='invalid sink registry'
        else:
            raise AssertionError
    checked('registry-validation')


def buffers():
    routing = sinks()
    b = setup(routing)
    routing.clear()
    assert 'doc' not in repr(entries[0])
    checked('redacted-record')
    for key in ('unknown','restricted','credential','private','privateagent','no-match'):
        assert b.issue(key) is None
        checked('no-approval-'+key)
    for key in ('question\n','{"label":"public"}','../host','question destination=other',None,b'question'):
        assert b.issue(key) is None
    checked('fixed-intent')
    for arg in (None, b'', bytearray(32), b'0'*32, b'1'*33):
        assert b.buffer(arg, agent)=='DENY'
    checked('fabricated-ticket')
    for duration in (True, 0, -2, 30001, 1.2, '5'):
        assert b.issue('snippet', duration) is None
    checked('ttl-range')
    for payload in (risky, restricted, agent, paste[:-1]+b'x', bytearray(paste), memoryview(paste), None):
        tok = b.issue('snippet')
        assert b.buffer(tok, payload)=='DENY' and b.buffer(tok,paste)=='DENY'
    checked('altered-or-mutable')
    assert b.buffer(b.issue('doc'),blob)=='DENY'
    assert b.file(b.issue('snippet'),99)=='DENY'
    checked('operation-binding')
    token = b.issue('snippet')
    assert setup().buffer(token, paste)=='DENY'
    assert not seen
    checked('principal-instance-binding')
    assert b.buffer(token,paste)=='HANDED_OFF'
    assert b.buffer(token,paste)=='DENY'
    assert b.buffer(b.issue('question'),agent)=='HANDED_OFF'
    assert seen==[('paste',paste),('agent',agent)]
    seen.clear()
    checked('single-use-correct-recipient')
    token = b.issue('question')
    assert b.install(2,entries) and b.buffer(token,agent)=='DENY'
    assert not b.install(1,entries) and b.issue('question') is None
    assert b.install(3,entries)
    checked('monotone-revision')
    token=b.issue('question')
    assert b.freeze() and b.freeze() and b.issue('question') is None
    assert not b.install(3,entries) and b.install(4,entries)
    assert b.buffer(token,agent)=='DENY'
    checked('explicit-revocation')
    prev=g._now
    try:
        g._now=lambda: 100
        pending=[b.issue('question',1) for _ in range(32)]
        assert len(set(pending))==32 and b.issue('question') is None
        checked('bounded-grants')
        g._now=lambda: 1_000_100
        assert b.buffer(pending[0],agent)=='DENY' and b.issue('snippet') is not None
        checked('expiry-and-reclaim')
    finally:
        g._now=prev
    assert not seen


def files(directory):
    p = directory / 'synthetic-only'
    p.write_bytes(blob)
    p.chmod(0o600)
    b=setup()
    with p.open('rb') as src:
        fd=src.fileno()
        src.seek(3)
        assert b.file(b.issue('doc'),fd)=='HANDED_OFF'
        assert src.tell()==3 and seen==[('home',blob)]
        seen.clear()
        checked('pread-preserves-position')
        alt=directory/'second'
        os.link(p,alt)
        assert b.file(b.issue('doc'),fd)=='DENY'
        alt.unlink()
        checked('hardlink-denied')
        p.chmod(0o666)
        assert b.file(b.issue('doc'),fd)=='DENY'
        p.chmod(0o600)
        checked('untrusted-mode-denied')
        p.write_bytes(restricted)
        assert b.file(b.issue('doc'),fd)=='DENY'
        checked('same-length-substitution')
        p.write_bytes(blob+b'x')
        assert b.file(b.issue('doc'),fd)=='DENY'
        checked('length-change')
        alt.write_bytes(blob)
        alt.replace(p)
        assert b.file(b.issue('doc'),fd)=='DENY'
        checked('unlinked-source')
    assert b.file(b.issue('doc'),fd)=='DENY'
    checked('closed-descriptor')
    rd,wr=os.pipe()
    try:
        assert b.file(b.issue('doc'),rd)=='DENY'
    finally:
        os.close(rd)
        os.close(wr)
    assert not seen
    checked('pipe-denied')
    p.chmod(0o600)
    def change_source(data):
        p.write_bytes(restricted)
        return capture('snapshot')(data)
    b=setup({**sinks(),upload_route:change_source})
    with p.open('rb') as src:
        assert b.file(b.issue('doc'),src.fileno())=='HANDED_OFF'
    assert seen==[('snapshot',blob)] and p.read_bytes()==restricted
    seen.clear()
    checked('snapshot-not-path')
    p.write_bytes(blob)
    prev=g._read_once
    for mode in ('expire','revoke'):
        original_clock=g._now
        g._now=lambda: 0
        invocation=[]
        def after_read(fd,n):
            invocation.append(True)
            snap=prev(fd,n)
            if mode=='expire':
                g._now=lambda: 1_000_000
            else:
                assert b.freeze() is False
            return snap
        g._read_once=after_read
        try:
            with p.open('rb') as src:
                assert b.file(b.issue('doc',1 if mode=='expire' else 500),src.fileno())=='DENY'
            assert invocation==[True] and b.freeze() and not seen
            b=setup()
            checked('after-read-'+mode)
        finally:
            g._read_once=prev
            g._now=original_clock


def races():
    b=setup()
    gate=threading.Barrier(8)
    token=b.issue('question')
    status=[]
    def work():
        gate.wait(4)
        status.append(b.buffer(token,agent))
    pool=[threading.Thread(target=work) for _ in range(8)]
    for t in pool:t.start()
    for t in pool:t.join(5)
    assert status.count('HANDED_OFF')==1 and status.count('DENY')==7
    assert seen==[('agent',agent)]
    seen.clear()
    checked('one-winner')
    started=threading.Event()
    finish=threading.Event()
    def slow(data):
        started.set()
        assert finish.wait(3)
        return True
    b=setup({**sinks(),('agent','helper'):slow})
    status=[]
    token=b.issue('question')
    other=b.issue('snippet')
    runner=threading.Thread(target=lambda:status.append(b.buffer(token,agent)))
    runner.start()
    assert started.wait(3)
    assert not b.freeze() and not b.install(2,entries)
    assert b.buffer(other,paste)=='DENY' and b.issue('question') is None
    finish.set()
    runner.join(3)
    assert status==['HANDED_OFF'] and b.freeze() and b.issue('question') is None
    checked('inflight-pending-then-frozen')
    for mode in ('exception','missing-ack','truthy-int'):
        def unknown(data):
            if mode=='exception':raise RuntimeError(warnings)
            return 1 if mode=='truthy-int' else None
        b=setup({**sinks(),('agent','helper'):unknown})
        suspect=b.issue('question')
        pending=b.issue('snippet')
        assert b.buffer(suspect,agent)=='HOLD' and b.issue('question') is None
        assert b.buffer(pending,paste)=='DENY'
        checked('receiver-'+mode)
    if os.name=='posix' and os.uname().sysname=='Linux':
        b=setup()
        token=b.issue('snippet')
        child=os.fork()
        if not child:
            os._exit(0 if b.buffer(token,paste)=='DENY' and b.issue('snippet') is None and not b.freeze() else 1)
        assert os.waitpid(child,0)[1]==0
        checked('inherited-process-denied')


def channels(d):
    # A pipe per recipient. These fixed local test consumers have no network stack.
    pairs = {action: os.pipe() for action in ("upload","agent","paste")}
    try:
        def route(name):
            def accept(data):
                return os.write(pairs[name][1],data)==len(data)
            return accept
        def receive(name,expected):
            ready,_,_=select.select([rd for rd,_ in pairs.values()],[],[],0)
            if expected is None:
                assert ready==[]
            else:
                assert ready==[pairs[name][0]] and os.read(ready[0],1024)==expected
                receive(None,None)
        b=setup({key:route(key[0]) for key in sinks()})
        path=d/'local'
        path.write_bytes(blob)
        path.chmod(0o600)
        with path.open('rb') as f:
            assert b.file(b.issue('doc'),f.fileno())=='HANDED_OFF'
            receive('upload',blob)
            checked('pipe-approved-upload')
            path.write_bytes(restricted)
            assert b.file(b.issue('doc'),f.fileno())=='DENY'
            receive(None,None)
            checked('pipe-restricted-denied')
        for name,action,payload in [('snippet','paste',paste),('question','agent',agent)]:
            assert b.buffer(b.issue(name),payload)=='HANDED_OFF'
            receive(action,payload)
            checked('pipe-'+action+'-approved')
            assert b.buffer(b.issue(name),risky)=='DENY'
            receive(None,None)
            checked('pipe-'+action+'-changed')
        tok=b.issue('question')
        assert b.freeze() and b.buffer(tok,agent)=='DENY'
        receive(None,None)
        checked('pipe-frozen-no-delivery')
    finally:
        for a,b in pairs.values():
            os.close(a)
            os.close(b)


def benchmark(d):
    p=d/'controlled'
    for size in [4096,1048576]:
        payload=b'a'*size
        p.write_bytes(payload)
        p.chmod(0o600)
        def sink(data):
            return data==payload
        broker=g.Broker({upload_route:sink})
        assert broker.install(1,(row(payload),))
        samples=[]
        with p.open('rb') as src:
            fd=src.fileno()
            for i in range(72):
                pair=[0,0]
                for mode in ((0,1) if i%4 in (0,3) else (1,0)):
                    t=time.perf_counter_ns()
                    if mode:assert broker.file(broker.issue('doc'),fd)=='HANDED_OFF'
                    else:assert sink(g._read_once(fd,size))
                    pair[mode]=time.perf_counter_ns()-t
                if i>=8:samples.append(pair)
        performance.append([size,samples])


def main():
    sink=io.StringIO()
    with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(sink),contextlib.redirect_stderr(sink):
        d=Path(temp)
        check_records()
        buffers()
        files(d)
        races()
        assert not seen
        channels(d)
        benchmark(d)
    assert not sink.getvalue()
    checked('no-output')
    print('CHECKS',json.dumps(checks,separators=(',',':')))
    print('SAMPLES',json.dumps(performance,separators=(',',':')))
    print('ENDPOINT_PASS',len(checks))


if __name__=='__main__':main()
