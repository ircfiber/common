module ircfiber.redis.away_leases;

/// Shared scripts and member conventions for the per-account last-client
/// lease set (`RedisKeys.awayClients`). One ZSET per user, scores are member
/// expiry in unix ms read from Redis server TIME inside the scripts — never
/// a gateway/bouncer/engine clock, so replicas with skewed clocks agree.
///
/// Members: `w:<connectionId>` (web socket, active), `i:<connectionId>`
/// (web socket, idle), `b:<sessionId>` (attached bouncer client, app
/// clients included). A zero-score `seen` sentinel marks initialised
/// tracking: only the sentinel left means an observed final departure,
/// while no key at all means tracking never started and must NOT read as
/// "everyone disconnected".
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

/// Renews one lease member with a server-time expiry.
/// KEYS[1] = lease key. ARGV[1] = member, ARGV[2] = lease ms, ARGV[3] = set TTL seconds.
/// Prunes expired members, upserts the member, ensures the sentinel, refreshes the TTL.
/// Returns 1.
enum string AWAY_LEASE_TOUCH_LUA = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
redis.call('ZADD',KEYS[1],nowMs+tonumber(ARGV[2]),ARGV[1])
redis.call('ZADD',KEYS[1],0,'seen')
redis.call('EXPIRE',KEYS[1],ARGV[3])
return 1`;

/// Builds the lease-refresh stanza (prune, preserve-idle renew, sentinel,
/// set TTL) against caller-chosen key/argument expressions, so the gateway
/// can fold it into its wider presence-write script atomically instead of
/// issuing a second round trip. Never flips idle back to active — only an
/// explicit `idle_away` frame swaps the form. Declares the Lua locals `t`,
/// `nowMs` and `expiry`: composers must not redeclare them (use the
/// standalone `*_LUA` scripts instead of mixing stanzas).
string awayLeaseRefreshStanza(string key, string conn, string leaseMs, string setTtl) @safe pure {
    return "local t=redis.call('TIME')\n"
        ~ "local nowMs=tonumber(t[1])*1000+math.floor(tonumber(t[2])/1000)\n"
        ~ "redis.call('ZREMRANGEBYSCORE'," ~ key ~ ",1,nowMs)\n"
        ~ "local expiry=nowMs+tonumber(" ~ leaseMs ~ ")\n"
        ~ "if redis.call('ZSCORE'," ~ key ~ ",'i:'.." ~ conn ~ ") then\n"
        ~ "redis.call('ZADD'," ~ key ~ ",expiry,'i:'.." ~ conn ~ ")\n"
        ~ "else\n"
        ~ "redis.call('ZADD'," ~ key ~ ",expiry,'w:'.." ~ conn ~ ")\n"
        ~ "end\n"
        ~ "redis.call('ZADD'," ~ key ~ ",0,'seen')\n"
        ~ "redis.call('EXPIRE'," ~ key ~ "," ~ setTtl ~ ")\n";
}

/// Web refresh preserving idle: renews the socket's existing `i:` member
/// when present, else the `w:` member.
/// KEYS[1] = lease key. ARGV[1] = connectionId, ARGV[2] = lease ms, ARGV[3] = set TTL seconds.
/// Returns 'i' when the idle membership was kept, else 'w'.
enum string AWAY_LEASE_WEB_REFRESH_LUA = awayLeaseRefreshStanza("KEYS[1]", "ARGV[1]", "ARGV[2]", "ARGV[3]")
    ~ "if redis.call('ZSCORE',KEYS[1],'i:'..ARGV[1]) then return 'i' else return 'w' end";

/// Idle swap for one web socket, retaining its current expiry so an idle
/// tab cannot extend (or shorten) its own lease by toggling state.
/// KEYS[1] = lease key. ARGV[1] = connectionId, ARGV[2] = '1' (idle) or '0' (active).
/// A socket with no live membership is unknown and never fabricated: returns 0.
/// Returns 1 on a swap (including a no-op swap to the form already held).
enum string AWAY_LEASE_SWAP_LUA = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
local cur=redis.call('ZSCORE',KEYS[1],'w:'..ARGV[1])
if not cur then cur=redis.call('ZSCORE',KEYS[1],'i:'..ARGV[1]) end
if not cur then return 0 end
redis.call('ZREM',KEYS[1],'w:'..ARGV[1],'i:'..ARGV[1])
if ARGV[2]=='1' then redis.call('ZADD',KEYS[1],cur,'i:'..ARGV[1])
else redis.call('ZADD',KEYS[1],cur,'w:'..ARGV[1]) end
return 1`;

/// Removes both web forms of one connection id from the lease set.
/// KEYS[1] = lease key. ARGV[1] = connectionId. Returns the removed count.
enum string AWAY_LEASE_REMOVE_LUA = `redis.call('ZREM',KEYS[1],'w:'..ARGV[1],'i:'..ARGV[1])
return 1`;

/// Engine sample: prunes expired members, then classifies.
/// KEYS[1] = lease key.
/// Returns exactly 'unknown' (no `seen` sentinel — tracking never started),
/// 'active' (any live `w:`/`b:`), 'idle' (only live `i:`) or 'empty'.
enum string AWAY_LEASE_SAMPLE_LUA = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
if not redis.call('ZSCORE',KEYS[1],'seen') then return 'unknown' end
local members=redis.call('ZRANGE',KEYS[1],0,-1)
local idleOnly=false
for _,m in ipairs(members) do
if string.sub(m,1,2)=='w:' or string.sub(m,1,2)=='b:' then return 'active' end
if string.sub(m,1,2)=='i:' then idleOnly=true end
end
if idleOnly then return 'idle' else return 'empty' end`;

/// Counted engine sample for minimum-client policies (simple_away
/// MinClients). Same verdict contract as `AWAY_LEASE_SAMPLE_LUA`, plus the
/// live lease count as a second word: exactly `'unknown 0'`,
/// `'active <n>'`, `'idle <n>'` or `'empty 0'`, where `<n>` counts live
/// `w:`/`b:`/`i:` members (the `seen` sentinel excluded). One round trip:
/// a minimum-client threshold never costs a second read.
enum string AWAY_LEASE_SAMPLE_VERBOSE_LUA = LUA_NOW_MS ~ `redis.call('ZREMRANGEBYSCORE',KEYS[1],1,nowMs)
if not redis.call('ZSCORE',KEYS[1],'seen') then return 'unknown 0' end
local members=redis.call('ZRANGE',KEYS[1],0,-1)
local live=0
local idleOnly=false
local verdict='empty'
for _,m in ipairs(members) do
local p=string.sub(m,1,2)
if p=='w:' or p=='b:' then verdict='active' live=live+1
elseif p=='i:' then idleOnly=true live=live+1 end
end
if verdict=='active' then return verdict..' '..live end
if idleOnly then return 'idle '..live end
return 'empty 0'`;

/// Pure classification of a lease member list (sentinel included), mirroring
/// `AWAY_LEASE_SAMPLE_LUA` without Redis. For unit tests and documentation;
/// the engine and gateway always sample through the script. Like the script,
/// members without a sentinel read `unknown` no matter what else is present:
/// the writers always mark `seen`, so a sentinel-less set is not a state the
/// engine may act on.
string awayLeaseState(string[] members) @safe pure nothrow {
    bool seen = false;
    foreach (m; members)
        if (m == AWAY_SEEN_SENTINEL) {
            seen = true;
            break;
        }
    if (!seen)
        return "unknown";
    bool idleOnly = false;
    foreach (m; members) {
        if (m == AWAY_SEEN_SENTINEL)
            continue;
        if (m.length > 2 && (m[0 .. 2] == AWAY_ACTIVE_PREFIX || m[0 .. 2] == AWAY_BNC_PREFIX))
            return "active";
        if (m.length > 2 && m[0 .. 2] == AWAY_IDLE_PREFIX)
            idleOnly = true;
    }
    return idleOnly ? "idle" : "empty";
}

@("awayLeaseState mirrors the sample script: unknown, active, idle, empty")
unittest {
    assert(awayLeaseState(null) == "unknown");
    assert(awayLeaseState(["w:abc"]) == "unknown", "members without a sentinel stay unknown");
    assert(awayLeaseState(["seen"]) == "empty");
    assert(awayLeaseState(["seen", "i:a"]) == "idle");
    assert(awayLeaseState(["seen", "i:a", "i:b"]) == "idle");
    assert(awayLeaseState(["seen", "i:a", "w:b"]) == "active");
    assert(awayLeaseState(["seen", "b:sid"]) == "active");
    assert(awayLeaseState(["seen", "w:a", "i:b", "b:c"]) == "active");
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
    bool active, idleOnly;
    foreach (m; members) {
        if (m.length < 2)
            continue;
        const p = m[0 .. 2];
        if (p == AWAY_ACTIVE_PREFIX || p == AWAY_BNC_PREFIX) {
            active = true;
            ++live;
        } else if (p == AWAY_IDLE_PREFIX) {
            idleOnly = true;
            ++live;
        }
    }
    if (active)
        return AwayLeaseCount("active", live);
    if (idleOnly)
        return AwayLeaseCount("idle", live);
    return AwayLeaseCount("empty", 0);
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
}
