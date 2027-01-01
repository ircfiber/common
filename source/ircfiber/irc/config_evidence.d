/** Ephemeral, watch-scoped evidence. Not part of IRC events, session or socket handoff. */
module ircfiber.irc.config_evidence;

import ircfiber.storage.redis : RedisStorage;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.models.network : NetworkConfig;
import ircfiber.netaddr : canonicalHost;
import ircfiber.irc.routing_policy : RouteKind, routeToken;
import std.conv : to;
import std.digest : toHexString;
import std.digest.hmac : HMAC;
import std.digest.sha : SHA256;
import std.uuid : randomUUID;
import vibe.data.json : Json, parseJsonString;

enum evidenceDescriptor = "irc:config:watch";
enum evidenceEpoch = "irc:config:epoch";
enum evidenceLease = "irc:config:lease";
enum evidenceFence = "irc:config:fence";
enum evidenceLimit = 10_000;

/// A short-lived comparison fingerprint, not an authenticator. The actual
/// lease token, intent and generation are checked by the native write script.
/// Take it before a final independent sample and compare inside the mutation;
/// no individual network identity leaves the script or goes into the guard.
enum EVIDENCE_FENCE_LUA = `
local function evidenceSafety(exits)
    local t = redis.call('TIME')
    local now = t[1]*1000 + math.floor(t[2]/1000)
    if redis.call('EXISTS','irc:holder:maintenance:write-exclusion') ~= 0
       or redis.call('HLEN','irc:assignments') > 10000 then return false end
    local assignments = redis.call('HGETALL','irc:assignments')
    for i=1,#assignments,2 do
        if redis.call('EXISTS','irc:routing:move:'..assignments[i]) ~= 0 then return false end
    end
    local facts = {assignments, redis.call('GET','irc:config:egressRoutingPolicy'),
        redis.call('GET','irc:config:routingHardBlocksActivated'),redis.call('GET','irc:config:routingSchemaVersion')}
    for _,id in ipairs(redis.call('SMEMBERS','irc:servers')) do
        local key = 'irc:server:'..id
        local raw = redis.call('HGET',key,'data')
        if not raw or redis.call('HGET',key,'isHealthy') ~= 'true'
           or redis.call('HGET',key,'draining') == 'true'
           or tonumber(redis.call('HGET',key,'hotswapAt') or '0') ~= 0
           or redis.call('EXISTS','irc:draining:'..id,'irc:holder:maintenance:active:'..id) ~= 0 then return false end
        local heartbeat = tonumber(redis.call('HGET',key,'lastHeartbeat'))
        local s = cjson.decode(raw)
        local r = s.configObservation
        if not heartbeat or heartbeat <= now-60000 or heartbeat > now+5000
           or not r or r.schema ~= 1 or not r.observedAtMs or r.observedAtMs <= now-60000
           or r.observedAtMs > now+5000 or s.draining then return false end
        r.observedAtMs = nil
        facts[#facts+1] = {id,r,s.priority,s.maxConnections,s.fallbackOnly,s.supportedRoutes,s.ipv6Prefix,
            redis.call('GET','irc:engine:config:'..id),redis.call('GET','irc:config:receipt:irc:engine:config:'..id)}
    end
    for _,label in ipairs(exits) do
        facts[#facts+1] = {label,redis.call('GET','irc:egress:admission:'..label)}
    end
    return redis.sha1hex(cjson.encode(facts))
end
local function configEvidenceValid(fence)
    local raw = redis.call('GET','irc:config:guard:'..fence)
    if not raw then return false end
    local guard = cjson.decode(raw)
    local key = 'irc:config:cohort:'..guard.id
    if redis.call('HGET',key,'seq') ~= guard.seq or redis.call('HEXISTS',key,'!') ~= 0
       or not redis.call('GET','irc:config:watch') then return false end
    for id,n in pairs(guard.counts) do
        if redis.call('XLEN','irc:config:attempts:'..guard.id..':'..id) ~= n then return false end
    end
    return evidenceSafety(guard.exits) == guard.safety
end
`;

struct EvidenceWatch {
    string id, engineId;
    int oldPriority, newPriority;
    bool oldFallback, newFallback;
    string secret;
    long epoch, revision, deadline;

    string cohort() const { return "irc:config:cohort:" ~ id; }
    string stream(string instanceId) const { return "irc:config:attempts:" ~ id ~ ":" ~ instanceId; }
    string token(string domain, string value) const {
        auto h = HMAC!SHA256(cast(const(ubyte)[])secret);
        h.put(cast(const(ubyte)[])domain);
        h.put(cast(const(ubyte)[])value);
        return h.finish().toHexString.idup;
    }
    string member(string networkId) const { return token("network:", networkId); }
    string hostToken(string host) const { return token("host:", canonicalHost(host)); }
    string endpoint(const ref NetworkConfig cfg) const {
        return token("endpoint:", canonicalHost(cfg.host) ~ "\x00" ~ cfg.port.to!string ~ ":"
            ~ (cast(int)cfg.tls).to!string ~ ":" ~ cfg.routing.toJson().toString());
    }
    string encode() const {
        return Json(["id": Json(id), "engineId": Json(engineId), "secret": Json(secret),
            "epoch": Json(epoch), "revision": Json(revision), "deadline": Json(deadline),
            "oldPriority": Json(oldPriority), "newPriority": Json(newPriority),
            "oldFallback": Json(oldFallback), "newFallback": Json(newFallback)]).toString();
    }
}

private struct EvidenceInstance {
    string server, instance, marker;
    bool ready;
}
private __gshared EvidenceInstance current;
private __gshared bool lost;

private EvidenceInstance instanceAccess(EvidenceInstance* update = null) nothrow {
    synchronized {
        if (update !is null) current = *update;
        return current;
    }
}
private bool exchangeLoss(bool value) nothrow {
    synchronized {
        bool prior = lost;
        lost = value;
        return prior;
    }
}

void setEvidenceInstance(string serverId, string instanceId, string overrideMarker, bool ready) nothrow {
    auto instance = EvidenceInstance(serverId, instanceId, overrideMarker, ready);
    instanceAccess(&instance);
}

// An unavailable evidence store must never turn a successful dial into a failure.
// Invalidate the entire observation rather than selectively losing inconvenient votes.
private void gap(RedisStorage redis, EvidenceWatch watch) nothrow {
    try {
        if (watch.id.length) {
            redis.getDb().eval!string(`
if redis.call('exists', KEYS[1]) == 1 then
    redis.call('hset', KEYS[1], '!', 'gap')
    redis.call('del', KEYS[2])
end
return {'ok'}`, [watch.cohort, evidenceFence], cast(string[])null);
            return;
        }
    } catch (Exception) {}
    exchangeLoss(true);
}

EvidenceWatch activeEvidence(RedisStorage redis) nothrow {
    if (redis is null) return EvidenceWatch.init;
    try {
        const raw = redis.getDb().get(evidenceDescriptor);
        const missed = exchangeLoss(false);
        if (!raw.length) return EvidenceWatch.init;
        auto d = parseJsonString(raw);
        EvidenceWatch w;
        w.id = d["id"].get!string;
        w.secret = d["secret"].get!string;
        w.engineId = d["engineId"].get!string;
        w.epoch = d["epoch"].get!long;
        w.revision = d["revision"].get!long;
        w.deadline = d["deadline"].get!long;
        w.oldPriority = d["oldPriority"].get!int;
        w.newPriority = d["newPriority"].get!int;
        w.oldFallback = d["oldFallback"].get!bool;
        w.newFallback = d["newFallback"].get!bool;
        if (!w.secret.length || !w.id.length || missed) {
            gap(redis, w);
            return EvidenceWatch.init;
        }
        return w;
    } catch (Exception) {
        gap(redis, EvidenceWatch.init);
        return EvidenceWatch.init;
    }
}

// Redis TIME is also the stream arrival clock. The membership hash is never
// resurrected; old writers cannot emit into a replacement watch. A concurrent
// event invalidates a sampled rollback decision, even after the Mongo claim.
private enum writer = `
local raw = redis.call('get', KEYS[1])
if not raw or redis.call('get', KEYS[2]) ~= ARGV[1] then return {'inactive'} end
local w = cjson.decode(raw)
local tm = redis.call('time')
local now = tm[1]*1000 + math.floor(tm[2]/1000)
if w.id ~= ARGV[2] or now >= w.deadline or redis.call('hget',KEYS[3],'ready') ~= w.id then return {'inactive'} end
local member, kind = ARGV[3], ARGV[4]
local function invalidate()
    redis.call('hset',KEYS[3],'!','gap')
    redis.call('del',KEYS[4])
    return {'invalid'}
end
if redis.call('hexists',KEYS[3],'!') == 1 then return {'inactive'} end
if kind == 'placement' then
    if redis.call('hexists',KEYS[3],'b:'..member) == 1 or redis.call('hexists',KEYS[3],'m:'..member) == 1 then
        return invalidate()
    end
    if redis.call('hget',KEYS[5],ARGV[5]) ~= ARGV[6] then return invalidate() end
    if redis.call('hexists',KEYS[3],'p:'..member) == 1 then return invalidate() end
    if redis.call('hincrby',KEYS[3],'size',1) > 10000 then return invalidate() end
    redis.call('hset',KEYS[3],'p:'..member,ARGV[7])
elseif kind == 'manual' then
    if redis.call('hexists',KEYS[3],'m:'..member) == 0 and redis.call('hexists',KEYS[3],'p:'..member) == 0 then return {'inactive'} end
    redis.call('hset',KEYS[3],'x:'..member,'1')
else
    if redis.call('hexists',KEYS[3],'x:'..member) == 1 then return {'inactive'} end
    if redis.call('hexists',KEYS[3],'m:'..member) == 0 and redis.call('hexists',KEYS[3],'p:'..member) == 0 then return {'inactive'} end
    if redis.call('hget',KEYS[5],ARGV[5]) ~= ARGV[6] or redis.call('exists',KEYS[7],KEYS[8],KEYS[9],KEYS[10]) > 0 then return invalidate() end
    if math.abs(now - tonumber(ARGV[8])) > 30000 then return invalidate() end
    local n = redis.call('hincrby',KEYS[3],'n:'..ARGV[9],1)
    if n > 10000 or redis.call('xlen',KEYS[6]) ~= n-1 then return invalidate() end
    redis.call('xadd',KEYS[6],'MAXLEN',10000,'*','event',ARGV[7])
    redis.call('expire',KEYS[6],1200)
end
redis.call('hincrby',KEYS[3],'seq',1)
redis.call('del',KEYS[4])
return {'ok'}`;

private bool publish(RedisStorage redis, EvidenceWatch w, string member, string kind,
        string networkId, string server = "", string data = "", long at = 0, string instance = "") nothrow {
    try {
        auto result = redis.getDb().eval!string(writer,
            [evidenceDescriptor, evidenceEpoch, w.cohort, evidenceFence, RedisKeys.networkAssignments(),
             w.stream(instance), RedisKeys.routingMove(networkId), RedisKeys.draining(server),
             "irc:holder:maintenance:active:" ~ server, "irc:holder:maintenance:write-exclusion"],
            [w.epoch.to!string, w.id, member, kind, networkId, server, data, at.to!string, instance]);
        if (!result.empty) return result.front == "ok";
    } catch (Exception) {}
    gap(redis, w);
    return false;
}

void placementEvidence(RedisStorage redis, EvidenceWatch watch, string networkId, const ref NetworkConfig cfg,
        string oldWinner, string newWinner, long revision) nothrow {
    if (!watch.id.length || !watch.engineId.length || !oldWinner.length || !newWinner.length) return;
    try {
        if (revision != watch.revision || cfg.id.toString() != networkId || !cfg.routing.valid
                || !cfg.routing.inherit || cfg.routing.preferredExit.length) { gap(redis, watch); return; }
        auto record = Json(["host": Json(watch.hostToken(cfg.host)), "endpoint": Json(watch.endpoint(cfg)),
            "old": Json(oldWinner), "owner": Json(newWinner)]);
        publish(redis, watch, watch.member(networkId), "placement", networkId, newWinner, record.toString());
    } catch (Exception) { gap(redis, watch); }
}

void excludeManualEvidence(RedisStorage redis, string networkId) nothrow {
    auto w = activeEvidence(redis);
    if (!w.id.length) return;
    try { publish(redis, w, w.member(networkId), "manual", networkId); }
    catch (Exception) { gap(redis, w); }
}

enum AttemptOutcome { excluded, exhausted, registered }

struct DialEvidence {
    EvidenceWatch watch;
    string attempt, socket, holder;
    private EvidenceInstance origin;
    private string member, endpoint, previous;
    private long start;
    long revision = -1;
    uint providers;
    string first;
    bool excluded, exhausted;

    void observe(long value) nothrow {
        if (revision < 0) revision = value;
        if (revision != value || (watch.id.length && watch.revision != value)) excluded = true;
    }
    void trying(RouteKind kind) {
        if (!providers) first = routeToken(kind);
        providers |= 1u << cast(uint)kind;
    }
    AttemptOutcome welcome(string id, string holderId, bool backlog) const nothrow {
        return !excluded && !backlog && socket.length && socket == id && holder.length && holder == holderId
            ? AttemptOutcome.registered : AttemptOutcome.excluded;
    }
    private string event(string outcome, long at) {
        return Json(["id": Json(attempt), "member": Json(member), "endpoint": Json(endpoint), "previous": Json(previous),
            "start": Json(start), "at": Json(at), "outcome": Json(outcome), "providers": Json(providers),
            "first": Json(first), "revision": Json(revision), "owner": Json(origin.server),
            "instance": Json(origin.instance), "marker": Json(origin.marker)]).toString();
    }
    void begin(RedisStorage redis, const ref NetworkConfig cfg, string server, long now, string previousEpoch = "") nothrow {
        if (!cfg.routing.inherit || !cfg.routing.valid || cfg.routing.preferredExit.length) return;
        auto w = activeEvidence(redis);
        if (!w.id.length) return;
        try {
            origin = instanceAccess();
            if (!origin.ready || !origin.instance.length || origin.server != server) { gap(redis, w); return; }
            watch = w;
            start = now;
            attempt = randomUUID().toString();
            auto network = cfg.id.toString();
            member = w.member(network);
            endpoint = w.endpoint(cfg);
            if (previousEpoch.length) previous = w.token("epoch:", previousEpoch);
            if (!publish(redis, w, member, "start", network, server, event("start", now), now, origin.instance))
                this = DialEvidence.init;
        } catch (Exception) { gap(redis, w); this = DialEvidence.init; }
    }
    void finish(RedisStorage redis, const ref NetworkConfig cfg, AttemptOutcome outcome, long now) nothrow {
        if (!attempt.length) return;
        try {
            const network = cfg.id.toString();
            if (excluded || !providers || revision != watch.revision || instanceAccess() != origin
                    || watch.endpoint(cfg) != endpoint || watch.member(network) != member
                    || cfg.disabled || cfg.servicesProvisioningPending) outcome = AttemptOutcome.excluded;
            const name = outcome == AttemptOutcome.registered ? "registered" :
                outcome == AttemptOutcome.exhausted && exhausted ? "exhausted" : "excluded";
            publish(redis, watch, member, "end", network, origin.server, event(name, now), now, origin.instance);
        } catch (Exception) { gap(redis, watch); }
        this = DialEvidence.init;
    }
}
