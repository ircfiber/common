module ircfiber.redis.away_leases;

/// Shared scripts and member conventions for the per-account last-client
/// lease set (`RedisKeys.awayClients`). One ZSET per user, scores are member
/// expiry in unix ms read from Redis server TIME inside the scripts — never
/// a gateway/bouncer/engine clock, so replicas with skewed clocks agree.
///
/// Members: `w:<connectionId>` (web socket, active), `i:<connectionId>`
/// (web socket, idle), `b:<sessionId>` (attached bouncer client, app
/// clients included). `w:u:<connectionId>` and `b:u:<sessionId>` are
/// connections nobody has used yet: a sleeping laptop wakes itself for a
/// minute and its page reconnects, but nobody is back. A zero-score `seen`
/// sentinel marks initialised tracking: only the sentinel left means an
/// observed final departure, while no key at all means tracking never
/// started and must NOT read as "everyone disconnected".
///
/// Writers (gateway web sockets via `ClientPresenceStore`, the bouncer via
/// `writePresence`) each renew only their own member; the engine samples
/// with `AWAY_LEASE_SAMPLE_LUA` and decides away state.

/// Member prefixes, in wire form.
enum string AWAY_ACTIVE_PREFIX = "w:";
/// ditto
enum string AWAY_IDLE_PREFIX = "i:";
/// ditto
enum string AWAY_BNC_PREFIX = "b:";
/// Follows `w:` or `b:` until somebody uses the connection. It keeps the
/// prefix, so an engine that does not know it yet still sees a client.
enum string AWAY_UNUSED_TAG = "u:";
/// Zero-score sentinel member marking initialised tracking.
enum string AWAY_SEEN_SENTINEL = "seen";

/// Refresh for the lease set itself: long enough that a crashed fleet's
/// leftovers vanish within a day, short enough that a permanently dark
/// account stops carrying a key. Renewed on every touch.
enum long AWAY_LEASE_SET_TTL_SECONDS = 24 * 3600;

/// Clerk for Redis TIME: `tonumber(t[1]) * 1000 + floor(us/1000)`.
private enum string LUA_NOW_MS = `local t=redis.call('TIME')
local nowMs=tonumber(t[1])*1000+math.floor(tonumber(t[2])/1000)
`;

/// Builds the lease-refresh stanza (prune, renew the form this connection
/// holds, sentinel, set TTL) against caller-chosen key/argument expressions,
/// so the gateway can fold it into its wider presence-write script atomically
/// instead of issuing a second round trip. A connection without a live lease
/// starts as `fresh`; a refresh alone never makes it active again. Declares
/// the Lua locals `t`, `nowMs` and `held` (the form kept, nil when the lease
/// started over): composers must not redeclare them (use the standalone
/// `*_LUA` scripts instead of mixing stanzas).
string awayLeaseRefreshStanza(string key, string conn, string leaseMs, string setTtl, string fresh) @safe pure {
    return LUA_NOW_MS
        ~ "redis.call('ZREMRANGEBYSCORE'," ~ key ~ ",1,nowMs)\n"
        ~ "local held\n"
        ~ "for _,form in ipairs({'w:','i:','w:u:'}) do\n"
        ~ "if redis.call('ZSCORE'," ~ key ~ ",form.." ~ conn ~ ") then held=form end\n"
        ~ "end\n"
        ~ "redis.call('ZADD'," ~ key ~ ",nowMs+tonumber(" ~ leaseMs ~ "),(held or " ~ fresh ~ ").." ~ conn ~ ")\n"
        ~ "redis.call('ZADD'," ~ key ~ ",0,'seen')\n"
        ~ "redis.call('EXPIRE'," ~ key ~ "," ~ setTtl ~ ")\n";
}

/// Marks one web socket idle or in use, retaining its current expiry so a
/// tab cannot extend (or shorten) its own lease by toggling state.
/// KEYS[1] = lease key. ARGV[1] = connectionId, ARGV[2] = '1' (idle) or
/// '0' (somebody is using it).
/// A socket with no live membership is unknown and never fabricated: returns 0.
/// Returns 1 on a swap (including a no-op swap to the form already held).
enum string AWAY_LEASE_SWAP_LUA = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
local cur
for _,form in ipairs({'w:','i:','w:u:'}) do cur=cur or redis.call('ZSCORE',KEYS[1],form..ARGV[1]) end
if not cur then return 0 end
redis.call('ZREM',KEYS[1],'w:'..ARGV[1],'i:'..ARGV[1],'w:u:'..ARGV[1])
redis.call('ZADD',KEYS[1],cur,(ARGV[2]=='1' and 'i:' or 'w:')..ARGV[1])
return 1`;

/// Prunes expired members, then leaves the `verdict` and the number of
/// `live` members (the `seen` sentinel excluded) in Lua locals.
private enum string LUA_CLASSIFY = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
local verdict,live='unknown',0
if redis.call('ZSCORE',KEYS[1],'seen') then
local has={}
for _,m in ipairs(redis.call('ZRANGE',KEYS[1],0,-1)) do
local kind=string.sub(m,1,2)
if kind=='w:' or kind=='b:' then kind=string.sub(m,3,4)=='u:' and 'unused' or 'active'
elseif kind=='i:' then kind='idle' else kind=nil end
if kind then has[kind]=true live=live+1 end
end
verdict=has.active and 'active' or has.unused and 'unused' or has.idle and 'idle' or 'empty'
end
`;

/// Engine sample: prunes expired members, then classifies.
/// KEYS[1] = lease key.
/// Returns exactly 'unknown' (no `seen` sentinel — tracking never started),
/// 'active' (any live `w:`/`b:` somebody has used), 'unused' (connected, but
/// nobody has used it yet), 'idle' (only live `i:`) or 'empty'.
enum string AWAY_LEASE_SAMPLE_LUA = LUA_CLASSIFY ~ `return verdict`;

/// Counted engine sample for minimum-client policies (simple_away
/// MinClients). Same verdict contract as `AWAY_LEASE_SAMPLE_LUA`, plus the
/// live lease count as a second word (`'active 2'`, `'empty 0'`). One round
/// trip: a minimum-client threshold never costs a second read.
enum string AWAY_LEASE_SAMPLE_VERBOSE_LUA = LUA_CLASSIFY ~ `return verdict..' '..live`;

/// Pure classification of a lease member list (sentinel included), mirroring
/// `AWAY_LEASE_SAMPLE_LUA` without Redis. For unit tests and documentation;
/// the engine and gateway always sample through the script. Like the script,
/// members without a sentinel read `unknown` no matter what else is present:
/// the writers always mark `seen`, so a sentinel-less set is not a state the
/// engine may act on.
string awayLeaseState(string[] members) @safe pure nothrow {
    return classifyAwayLeaseCount(members).verdict;
}

@("awayLeaseState mirrors the sample script: unknown, active, unused, idle, empty")
unittest {
    assert(awayLeaseState(null) == "unknown");
    assert(awayLeaseState(["w:abc"]) == "unknown", "members without a sentinel stay unknown");
    assert(awayLeaseState(["seen"]) == "empty");
    assert(awayLeaseState(["seen", "i:a"]) == "idle");
    assert(awayLeaseState(["seen", "i:a", "i:b"]) == "idle");
    assert(awayLeaseState(["seen", "i:a", "w:b"]) == "active");
    assert(awayLeaseState(["seen", "b:sid"]) == "active");
    assert(awayLeaseState(["seen", "w:a", "i:b", "b:c"]) == "active");
    // Connected but never used: nobody is back, and nobody has left either.
    assert(awayLeaseState(["seen", "w:u:a"]) == "unused");
    assert(awayLeaseState(["seen", "b:u:sid", "i:a"]) == "unused");
    assert(awayLeaseState(["seen", "w:u:a", "w:b"]) == "active");
    // An iOS lease carries its own tag and always counts as used.
    assert(awayLeaseState(["seen", "w:ios:a", "w:u:b"]) == "active");
    // A bare "seen" prefix lookalike with no colon is not a member of any class.
    assert(awayLeaseState(["seen", "w"]) == "empty");
}

/// Verdict plus live-member count, mirroring
/// `AWAY_LEASE_SAMPLE_VERBOSE_LUA` without Redis. For unit tests and the
/// counted sampler; the engine always samples through the script.
struct AwayLeaseCount {
    string verdict;
    long live;
}

AwayLeaseCount classifyAwayLeaseCount(string[] members) @safe pure nothrow {
    bool seen;
    foreach (m; members)
        if (m == AWAY_SEEN_SENTINEL) {
            seen = true;
            break;
        }
    if (!seen)
        return AwayLeaseCount("unknown", 0);
    long live;
    bool active, unused, idle;
    foreach (m; members) {
        if (m.length < 2)
            continue;
        const p = m[0 .. 2];
        if (p == AWAY_ACTIVE_PREFIX || p == AWAY_BNC_PREFIX) {
            if (m.length >= 4 && m[2 .. 4] == AWAY_UNUSED_TAG)
                unused = true;
            else
                active = true;
        } else if (p == AWAY_IDLE_PREFIX) {
            idle = true;
        } else {
            continue;
        }
        ++live;
    }
    return AwayLeaseCount(active ? "active" : unused ? "unused" : idle ? "idle" : "empty", live);
}

@("classifyAwayLeaseCount mirrors the verbose script: verdict plus live count")
unittest {
    assert(classifyAwayLeaseCount(null) == AwayLeaseCount("unknown", 0));
    assert(classifyAwayLeaseCount(["w:abc"]) == AwayLeaseCount("unknown", 0));
    assert(classifyAwayLeaseCount(["seen"]) == AwayLeaseCount("empty", 0));
    assert(classifyAwayLeaseCount(["seen", "w"]) == AwayLeaseCount("empty", 0));
    assert(classifyAwayLeaseCount(["seen", "i:a"]) == AwayLeaseCount("idle", 1));
    assert(classifyAwayLeaseCount(["seen", "i:a", "i:b"]) == AwayLeaseCount("idle", 2));
    assert(classifyAwayLeaseCount(["seen", "i:a", "w:b"]) == AwayLeaseCount("active", 2));
    assert(classifyAwayLeaseCount(["seen", "b:sid"]) == AwayLeaseCount("active", 1));
    assert(classifyAwayLeaseCount(["seen", "w:a", "i:b", "b:c"]) == AwayLeaseCount("active", 3));
    assert(classifyAwayLeaseCount(["seen", "w:u:a", "i:b"]) == AwayLeaseCount("unused", 2));
}
