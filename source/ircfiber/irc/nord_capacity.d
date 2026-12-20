/// Admission for physical sessions on IRC Fiber's dedicated Nord subscription.
/// The only creator of this ledger is the fenced cold-activation command.
module ircfiber.irc.nord_capacity;

import ircfiber.redis.protocol : RedisKeys;
import vibe.db.redis.redis : RedisDatabase;

enum NordVerdict { unavailable, full, acquired }

struct NordPermit {
    NordVerdict verdict;
    string generation, token;

    @property string reason() const {
        final switch (verdict) {
            case NordVerdict.acquired: return "";
            case NordVerdict.full: return "nord_capacity_full";
            case NordVerdict.unavailable: return "nord_capacity_unavailable";
        }
    }
}

struct NordReservation { string generation, token, kind, incarnation, owner; }

// INFO and the mutation must run in one invocation on the same primary: a
// persisted activation from before a Redis restart must not authorize a dial.
// Validate even on release. Neither corruption nor an ambiguous transport
// reply grants authority to repair, retry an acquire, or infer closure.
private enum ledger = `
local k = KEYS[1]
local function uuid(s)
    if not s or #s ~= 36 then return false end
    local a,b,c,d,e = s:match('^([0-9a-f]+)%-([0-9a-f]+)%-([0-9a-f]+)%-([0-9a-f]+)%-([0-9a-f]+)$')
    return a and #a == 8 and #b == 4 and #c == 4 and #d == 4 and #e == 12
end
local function token(s)
    return uuid(s) or (s and #s == 32 and s:match('^[0-9a-f]+$'))
end
local function owner(kind,inc,id)
    return (kind == 'holder' or kind == 'probe' or kind == 'image') and uuid(inc)
       and id and #id <= 128 and id:match('^[A-Za-z0-9_%.%-]+$')
end
if redis.call('TYPE', k).ok ~= 'hash' or redis.call('PTTL', k) ~= -1 then return 'unavailable' end
local n = redis.call('HLEN', k)
if n < 1 or n > 11 then return 'unavailable' end
local active = redis.call('HGET', k, 'active')
if not active then return 'unavailable' end
local run,gen = active:match('^([0-9a-f]+):(.+)$')
if not run or #run ~= 40 or not uuid(gen) then return 'unavailable' end
if redis.call('INFO', 'server'):match('\nrun_id:([0-9a-f]+)\r\n') ~= run or
   redis.call('INFO', 'replication'):match('\nrole:([^\r]+)\r\n') ~= 'master' then return 'unavailable' end
local rows = redis.call('HGETALL', k)
for i=1,#rows,2 do
    if rows[i] ~= 'active' then
        local kind,inc,id = rows[i+1]:match('^([^|]+)|([^|]+)|([^|]+)$')
        if not token(rows[i]) or not owner(kind,inc,id) then return 'unavailable' end
    end
end
`;

private enum acquire = ledger ~ `
local t,kind,inc,id = unpack(ARGV)
if not token(t) or not owner(kind,inc,id) or redis.call('HEXISTS',k,t) == 1 then return 'unavailable' end
if n == 11 then return 'full' end
redis.call('HSET', k, t, kind..'|'..inc..'|'..id)
return active
`;

private enum release = ledger ~ `
if not token(ARGV[2]) or ARGV[1] ~= active then return 'unavailable' end
redis.call('HDEL', k, ARGV[2])
return 'ok'
`;

private enum list = ledger ~ `
local out = {active}
for i=1,#rows,2 do
    if rows[i] ~= 'active' then out[#out+1] = rows[i]..'|'..rows[i+1] end
end
return table.concat(out, '\n')
`;

/// Gateway probe and image-proxy leases last seconds (curl --max-time 6–10 s,
/// IRC probes less). One older than this lost its release with its process or
/// to an ambiguous reply, and the next gateway lease returns it.
enum long NORD_LEASE_EXPIRY_MS = 10 * 60 * 1000;

// Gateway (probe/image) seats whose UUIDv7 token is older than ARGV[1] ms by
// Redis time. Holder seats keep their terminal-evidence reconciliation, and a
// token without a timestamp is never inferred stale.
private enum reclaim = ledger ~ `
local maxAge = tonumber(ARGV[1])
if not maxAge or maxAge < 60000 then return 'unavailable' end
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local freed = 0
for i=1,#rows,2 do
    local s, kind = rows[i], rows[i+1]:match('^([^|]+)|')
    if s ~= 'active' and (kind == 'probe' or kind == 'image') and uuid(s) and s:sub(15,15) == '7'
       and now - tonumber(s:sub(1,8)..s:sub(10,13), 16) > maxAge then
        redis.call('HDEL', k, s)
        freed = freed + 1
    end
end
return 'reclaimed:'..freed
`;

private string invoke(RedisDatabase db, string script, string[] args = null) {
    if (db.client is null || db.index != 0)
        throw new Exception("nord_capacity_unavailable");
    auto reply = db.eval!string(script, [RedisKeys.nordCapacity()], args);
    if (reply.empty) throw new Exception("empty Nord capacity reply");
    return reply.front.idup;
}

/// A lost acquire response leaves the slot occupied; only acquired may dial.
NordPermit tryAcquireNordCapacity(RedisDatabase db, string kind, string incarnation,
                                  string owner, string token) {
    try {
        auto result = invoke(db, acquire, [token, kind, incarnation, owner]);
        if (result == "full") return NordPermit(NordVerdict.full);
        if (result.length == 77 && result[40] == ':')
            return NordPermit(NordVerdict.acquired, result, token);
    } catch (Exception) { }
    return NordPermit.init;
}

/// True also for an absent token *in this intact generation*: permits safe
/// holder terminal-evidence acknowledgement after a release/ack crash.
bool releaseNordCapacity(RedisDatabase db, string generation, string token) {
    try { return invoke(db, release, [generation, token]) == "ok"; }
    catch (Exception) { return false; }
}

/// Token for a gateway lease: a UUIDv7 whose leading 48 bits are the
/// acquisition time in Unix ms, so an expired lease is recognisable from the
/// ledger alone (reclaimExpiredNordLeases).
string nordLeaseToken() @safe {
    import std.datetime.systime : Clock;
    import std.datetime.timezone : UTC;
    const now = Clock.currTime(UTC());
    return leaseTokenAt(now.toUnixTime!long * 1000 + now.fracSecs.total!"msecs");
}

private string leaseTokenAt(long unixMs) @safe {
    import std.uuid : randomUUID, UUID;
    ubyte[16] data = randomUUID().data;
    foreach (i; 0 .. 6) data[i] = cast(ubyte)(unixMs >> (8 * (5 - i)));
    data[6] = cast(ubyte)((data[6] & 0x0F) | 0x70); // version 7
    data[8] = cast(ubyte)((data[8] & 0x3F) | 0x80); // RFC 9562 variant
    return UUID(data).toString();
}

/// Returns expired gateway (probe/image) seats to the ledger. Holder seats and
/// tokens without a timestamp are never touched. Throws when the ledger is
/// unavailable, like nordReservations.
size_t reclaimExpiredNordLeases(RedisDatabase db, long maxAgeMs = NORD_LEASE_EXPIRY_MS) {
    import std.algorithm.searching : startsWith;
    import std.conv : to;
    enum prefix = "reclaimed:";
    const reply = invoke(db, reclaim, [maxAgeMs.to!string]);
    if (!reply.startsWith(prefix)) throw new Exception("nord_capacity_unavailable");
    return reply[prefix.length .. $].to!size_t;
}

@("nordLeaseToken: a UUIDv7 carrying its acquisition time in Unix ms")
unittest {
    import std.conv : to;
    import std.datetime.systime : Clock;
    import std.datetime.timezone : UTC;
    long nowMs() {
        const now = Clock.currTime(UTC());
        return now.toUnixTime!long * 1000 + now.fracSecs.total!"msecs";
    }
    const before = nowMs();
    const token = nordLeaseToken();
    const after = nowMs();
    assert(token.length == 36 && token[8] == '-' && token[13] == '-' && token[14] == '7');
    assert(token[19] == '8' || token[19] == '9' || token[19] == 'a' || token[19] == 'b');
    const at = (token[0 .. 8] ~ token[9 .. 13]).to!long(16);
    assert(at >= before && at <= after);
}

@("reclaimExpiredNordLeases: returns only expired UUIDv7 gateway seats")
unittest {
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    import std.datetime.systime : Clock;
    import std.datetime.timezone : UTC;
    import std.exception : assertThrown;
    import std.uuid : randomUUID;
    auto redis = isolatedTestRedis("reclaimExpiredNordLeases");
    if (redis is null) return;
    scope(exit) redis.close();
    auto db = redis.getDb();
    const key = RedisKeys.nordCapacity();
    db.del(key);
    scope(exit) db.del(key);
    const runId = db.eval!string(
        `return redis.call('INFO', 'server'):match('\nrun_id:([0-9a-f]+)\r\n')`, [key]).front.idup;
    const now = Clock.currTime(UTC());
    const nowMs = now.toUnixTime!long * 1000 + now.fracSecs.total!"msecs";
    const inc = randomUUID().toString();
    const staleProbe = leaseTokenAt(nowMs - 11 * 60 * 1000);
    const staleImage = leaseTokenAt(nowMs - 30 * 60 * 1000);
    db.hset(key, "active", runId ~ ":" ~ randomUUID().toString());
    db.hset(key, "0123456789abcdef0123456789abcdef", "holder|" ~ inc ~ "|ovh");
    db.hset(key, leaseTokenAt(nowMs - 60 * 60 * 1000), "holder|" ~ inc ~ "|ovh");
    db.hset(key, staleProbe, "probe|" ~ inc ~ "|picker");
    db.hset(key, staleImage, "image|" ~ inc ~ "|image-proxy");
    db.hset(key, leaseTokenAt(nowMs), "probe|" ~ inc ~ "|irc-probe");
    db.hset(key, randomUUID().toString(), "probe|" ~ inc ~ "|picker");
    assertThrown(reclaimExpiredNordLeases(db, 1000));
    assert(reclaimExpiredNordLeases(db) == 2);
    auto left = nordReservations(db);
    assert(left.length == 4);
    foreach (r; left) assert(r.token != staleProbe && r.token != staleImage);
    assert(reclaimExpiredNordLeases(db) == 0);
}

/// A bounded, atomic snapshot for reconciliation. Failure is NOT an empty list.
NordReservation[] nordReservations(RedisDatabase db) {
    import std.array : split;
    auto lines = invoke(db, list).split("\n");
    if (!lines.length || lines[0].length != 77 || lines[0][40] != ':' || lines.length > 11)
        throw new Exception("nord_capacity_unavailable");
    auto records = new NordReservation[lines.length - 1];
    foreach (i, line; lines[1 .. $]) {
        auto parts = line.split("|");
        if (parts.length != 4) throw new Exception("nord_capacity_unavailable");
        records[i] = NordReservation(lines[0], parts[0], parts[1], parts[2], parts[3]);
    }
    return records;
}
