// Dormant local response primitive, for an already authorized administrator.
// No socket, command, URL, session ID or untrusted argument is accepted.
// The caller owns the maintenance window and the private local connection.
const anonymous = '00000000000000000000000000000000';

function snapshot(bus) {
    let rows = bus.call('session', 'list', {}, 'multiple');
    if (bus.error() != null || type(rows) != 'array' || length(rows) > 257)
        return null;
    let seen = {};
    let pending = [];
    for (let row in rows) {
        if (type(row) != 'object')
            return null;
        let sid = row.ubus_rpc_session;
        if (type(sid) != 'string' || length(sid) != 32 ||
            !match(sid, /^[a-f0-9]{32}$/) || exists(seen, sid))
            return null;
        seen[sid] = true;
        if (sid != anonymous)
            push(pending, sid);
    }
    if (!exists(seen, anonymous))
        return null;
    return pending;
}

// Require a separate explicit call to retire an entire management session set.
// Never chase new sessions in a loop. A partial result always requires review.
export function retireRpcdSessions(bus) {
    let pending = snapshot(bus);
    if (pending == null)
        return 'HOLD';
    for (let sid in pending) {
        bus.call('session', 'destroy', { ubus_rpc_session: sid });
        if (bus.error() != null)
            return 'HOLD';
    }
    let left = snapshot(bus);
    if (left == null || length(left))
        return 'HOLD';
    return length(pending) ? 'RETIRED' : 'EMPTY';
}
