/** Durable routing policy and rolling-upgrade fences. Reads never default or
 * keep a stale permissive cache; writes never reconnect established sessions.
 */
module ircfiber.irc.routing_policy_store;

import std.conv : to;
import std.uuid : randomUUID;
import ircfiber.irc.config_observation : FleetMutation, FleetRecord, readFleetRecord,
    fleetMarkerKey, FLEET_MUTATION_LUA;
import vibe.data.json : Json, parseJsonString;
import vibe.db.redis.redis : RedisDatabase;
import ircfiber.irc.routing_policy;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.network_write_gate : NetworkWriteUnavailableException, NetworkWriter,
    runNetworkWrite, runNetworkRedisMutation;

class RoutingPolicyUnavailableException : Exception {
    this(string message = "Routing policy unavailable") { super(message); }
}

class RoutingPolicyConflictException : Exception {
    long currentRevision;
    this(long revision) {
        super("Routing policy revision conflict");
        currentRevision = revision;
    }
}

class RoutingUpgradeException : Exception {
    string code = "routing_upgrade_in_progress";
    this() { super("Routing upgrade in progress"); }
}

private RoutingPolicyDocument readPolicy(RedisDatabase db, out string raw) {
    try {
        raw = db.get(RedisKeys.egressRoutingPolicy());
        if (!raw.length) throw new RoutingPolicyUnavailableException();
        return routingPolicyFromJson(parseJsonString(raw));
    } catch (RoutingPolicyUnavailableException e) { throw e; }
    catch (Exception) { throw new RoutingPolicyUnavailableException(); }
}

RoutingPolicyDocument loadRoutingPolicy(RedisDatabase db) {
    string raw;
    return readPolicy(db, raw);
}

EffectiveRoutingPolicy loadEffectiveRoutingPolicy(RedisDatabase db, string host,
                                                   const RoutingPreferences preferences) {
    try return resolveRoutingPolicy(loadRoutingPolicy(db), host, preferences);
    catch (Exception) {
        EffectiveRoutingPolicy blocked;
        blocked.available = false;
        blocked.errorCode = "routing_policy_unavailable";
        return blocked;
    }
}

bool hasAdministrativeBlocks(const RoutingPolicyDocument doc) pure @safe nothrow @nogc {
    if (doc.global.blockedRoutes.length) return true;
    foreach (rule; doc.hosts) if (rule.policy.blockedRoutes.length) return true;
    return false;
}

/// Fresh gate check, not an assertion that a registered engine is healthy or
/// supports any particular route. Placement performs those separate checks.
void requireRoutingUpgrade(RedisDatabase db, string serverId = "") {
    try {
        if (db.get(RedisKeys.routingSchemaVersion()) != "1") throw new RoutingUpgradeException();
        if (serverId.length) {
            const raw = db.hget(RedisKeys.server(serverId), "data");
            auto metadata = parseJsonString(raw);
            if (metadata.type != Json.Type.object
                    || metadata["routingPolicyVersion"].type != Json.Type.int_
                    || metadata["routingPolicyVersion"].get!long != 1)
                throw new RoutingUpgradeException();
        }
    } catch (RoutingUpgradeException e) { throw e; }
    catch (Exception) { throw new RoutingUpgradeException(); }
}

/// Includes orphaned/stale/hot-swap hashes, not just the currently healthy set.
bool routingEnginesPolicyAware(RedisDatabase db) {
    try {
        auto reply = db.eval!string(ENGINE_GATE_SCRIPT,
            [RedisKeys.serverList()], [RedisKeys.server("")]);
        return !reply.empty && reply.front == "1";
    } catch (Exception) { return false; }
}

/// Same complete fleet coverage as routing policy, including orphan hashes.
bool zncStatusEnginesConfigAware(RedisDatabase db) {
    try {
        auto reply = db.eval!string(ZNC_ENGINE_GATE_SCRIPT,
            [RedisKeys.serverList()], [RedisKeys.server("")]);
        return !reply.empty && reply.front == "1";
    } catch (Exception) { return false; }
}

/// Independent from the original ZNC gate: an old owner can still accept
/// endpoint edits, but must not silently ignore a new module configuration.
bool zncHostedEnginesAware(RedisDatabase db) {
    try {
        auto reply = db.eval!string(ZNC_HOSTED_GATE_SCRIPT,
            [RedisKeys.serverList()], [RedisKeys.server("")]);
        return !reply.empty && reply.front == "1";
    } catch (Exception) { return false; }
}

/// Outbound client-certificate fleet gate, separate from every ZNC version.
/// True only when every registered engine (including orphans/stale/hot-swap
/// hashes) advertises `certIdentityVersion == 1`. The broker gates
/// certificate issuance/activation on capable owners AND holders; DIAL-time
/// enforcement is per-socket and needs no fleet gate. Never a fallback: an
/// incapable or unknown fleet refuses new certificate writes, never an
/// uncertified dial for an unconfigured account.
bool certIdentityEnginesAware(RedisDatabase db) {
    try {
        auto reply = db.eval!string(CERT_IDENTITY_GATE_SCRIPT,
            [RedisKeys.serverList()], [RedisKeys.server("")]);
        return !reply.empty && reply.front == "1";
    } catch (Exception) { return false; }
}

/// Capture exact CAS bytes and activation alongside the receipt, never as
/// separate reads straddling another writer.
FleetRecord routingPolicyRecord(RedisDatabase db) {
    try {
        auto record = readFleetRecord(db, RedisKeys.egressRoutingPolicy(),
            RedisKeys.routingHardBlocksActivated());
        if (!record.raw.length) throw new RoutingPolicyUnavailableException();
        return record;
    } catch (Exception) { throw new RoutingPolicyUnavailableException(); }
}

/// The policy must already be explicitly seeded by the controlled migration.
/// Revision and rollback activation are committed together, with no TTL.
RoutingPolicyDocument saveRoutingPolicy(RedisDatabase db, long expectedRevision,
                                        const RoutingPolicyDocument proposed,
                                        FleetMutation mutation = FleetMutation.init) {
    auto validated = validatePolicySave(expectedRevision, proposed);
    Exception refusal;
    auto saved = runNetworkWrite!RoutingPolicyDocument(db, (ref NetworkWriter writer) {
        // Surface authoritative domain refusals after the owner returns.
        // An uncertain Redis callback still leaves its tracked step sticky.
        try return saveValidatedRoutingPolicy(db, expectedRevision, validated, writer, mutation);
        catch (RoutingPolicyConflictException e) { refusal = e; }
        catch (RoutingUpgradeException e) { refusal = e; }
        catch (RoutingPolicyUnavailableException e) { refusal = e; }
        return RoutingPolicyDocument.init;
    });
    if (refusal !is null) throw refusal;
    return saved;
}

RoutingPolicyDocument saveRoutingPolicy(RedisDatabase db, long expectedRevision,
        const RoutingPolicyDocument proposed, ref NetworkWriter writer) {
    auto validated = validatePolicySave(expectedRevision, proposed);
    return saveValidatedRoutingPolicy(db, expectedRevision, validated, writer);
}

private RoutingPolicyDocument validatePolicySave(long expectedRevision,
        const RoutingPolicyDocument proposed) {
    auto validated = routingPolicyFromJson(proposed.toJson());
    if (expectedRevision < 0 || expectedRevision >= MAX_ROUTING_POLICY_REVISION
            || validated.revision != expectedRevision)
        throw new RoutingValidationException("expectedRevision must match policy.revision and permit an exact increment");
    return validated;
}

private RoutingPolicyDocument saveValidatedRoutingPolicy(RedisDatabase db, long expectedRevision,
        const RoutingPolicyDocument validated, ref NetworkWriter writer,
        FleetMutation mutation = FleetMutation.init) {
    requireRoutingUpgrade(db);
    const record = routingPolicyRecord(db);
    RoutingPolicyDocument current;
    try current = routingPolicyFromJson(parseJsonString(record.raw));
    catch (Exception) { throw new RoutingPolicyUnavailableException(); }
    if (current.revision != expectedRevision ||
        (mutation.operationId.length && record != mutation.expected))
        throw new RoutingPolicyConflictException(current.revision);
    if (!mutation.operationId.length) mutation.operationId = randomUUID().toString();
    // A string placeholder avoids Redis cjson's limited numeric output precision.
    // Lua performs the increment and emits an exact integer, not a rounded JSON number.
    auto next = validated.toJson();
    next["revision"] = Json("__ircfiber_revision__");
    try {
        const replyRaw = runNetworkRedisMutation!string(writer, (RedisDatabase actualDb) {
            auto reply = actualDb.eval!string(SAVE_SCRIPT,
                [RedisKeys.egressRoutingPolicy(), RedisKeys.routingHardBlocksActivated(),
                 RedisKeys.routingSchemaVersion(), RedisKeys.serverList(),
                 fleetMarkerKey(RedisKeys.egressRoutingPolicy())],
                [record.raw, expectedRevision.to!string, next.toString(), hasAdministrativeBlocks(validated) ? "1" : "0",
                 RedisKeys.server(""), record.marker, record.activated ? "1" : "",
                 mutation.operationId, mutation.fence, mutation.deadlineMs.to!string]);
            if (reply.empty) throw new RoutingPolicyUnavailableException();
            return reply.front.idup;
        });
        auto result = parseJsonString(replyRaw);
        if (result["state"].type != Json.Type.string) throw new RoutingPolicyUnavailableException();
        switch (result["state"].get!string) {
            case "ok":
                return routingPolicyFromJson(parseJsonString(result["raw"].get!string));
            case "changed": {
                RoutingPolicyDocument newer;
                try newer = routingPolicyFromJson(parseJsonString(result["raw"].get!string));
                catch (Exception) { throw new RoutingPolicyUnavailableException(); }
                throw new RoutingPolicyConflictException(newer.revision);
            }
            case "upgrade": throw new RoutingUpgradeException();
            case "maintenance": throw new NetworkWriteUnavailableException();
            default: throw new RoutingPolicyUnavailableException();
        }
    } catch (NetworkWriteUnavailableException e) { throw e;
    } catch (RoutingPolicyConflictException e) { throw e; }
    catch (RoutingUpgradeException e) { throw e; }
    catch (RoutingPolicyUnavailableException e) { throw e; }
    catch (Exception) { throw new RoutingPolicyUnavailableException(); }
}

private enum ENGINE_GATE_FUNCTION = q"LUA
local function enginesAware(setKey, prefix, field)
  field = field or 'routingPolicyVersion'
  local ids = {}
  for _, id in ipairs(redis.call('SMEMBERS', setKey)) do ids[id] = true end
  local cursor = '0'
  repeat
    local batch = redis.call('SCAN', cursor, 'MATCH', prefix .. '*', 'COUNT', 100)
    cursor = batch[1]
    for _, key in ipairs(batch[2]) do ids[string.sub(key, #prefix + 1)] = true end
  until cursor == '0'
  for id, _ in pairs(ids) do
    local raw = redis.call('HGET', prefix .. id, 'data')
    if not raw then return false end
    local ok, metadata = pcall(cjson.decode, raw)
    if not ok or type(metadata) ~= 'table' or metadata[field] ~= 1 then return false end
  end
  return true
end
LUA";

private enum ZNC_ENGINE_GATE_SCRIPT = ENGINE_GATE_FUNCTION ~ q"LUA
if enginesAware(KEYS[1], ARGV[1], 'zncStatusConfigVersion') then return '1' else return '0' end
LUA";

private enum ZNC_HOSTED_GATE_SCRIPT = ENGINE_GATE_FUNCTION ~ q"LUA
if enginesAware(KEYS[1], ARGV[1], 'zncHostedConfigVersion') then return '1' else return '0' end
LUA";

private enum CERT_IDENTITY_GATE_SCRIPT = ENGINE_GATE_FUNCTION ~ q"LUA
if enginesAware(KEYS[1], ARGV[1], 'certIdentityVersion') then return '1' else return '0' end
LUA";

private enum ENGINE_GATE_SCRIPT = ENGINE_GATE_FUNCTION ~ q"LUA
if enginesAware(KEYS[1], ARGV[1]) then return '1' else return '0' end
LUA";

private enum SAVE_SCRIPT = ENGINE_GATE_FUNCTION ~ FLEET_MUTATION_LUA ~ q"LUA
if redis.call('EXISTS', 'irc:holder:maintenance:write-exclusion') ~= 0 then return cjson.encode({state='maintenance'}) end
if redis.call('GET', KEYS[3]) ~= '1' then return cjson.encode({state='upgrade'}) end
local current = redis.call('GET', KEYS[1])
if not current then return cjson.encode({state='unavailable'}) end
local marker = redis.call('GET', KEYS[5])
local activation = redis.call('GET', KEYS[2])
if current ~= ARGV[1] or marker == '' or (marker or '') ~= ARGV[6]
    or activation == '' or (activation or '') ~= ARGV[7] then
  return cjson.encode({state='changed', raw=current})
end
if (ARGV[4] == '1' or redis.call('EXISTS', KEYS[2]) == 1) and not enginesAware(KEYS[4], ARGV[5]) then
  return cjson.encode({state='upgrade'})
end
local revision = tonumber(ARGV[2]) + 1
local encoded, count = string.gsub(ARGV[3], '"revision":"__ircfiber_revision__"',
  '"revision":' .. string.format('%.0f', revision), 1)
if count ~= 1 then return cjson.encode({state='unavailable'}) end
if not admitFleetChange(ARGV[8], ARGV[9], ARGV[10]) then
  return cjson.encode({state='changed', raw=current})
end
redis.call('MSET', KEYS[1], encoded, KEYS[5], ARGV[8])
if ARGV[4] == '1' then redis.call('SET', KEYS[2], '1') end
return cjson.encode({state='ok', raw=encoded})
LUA";
