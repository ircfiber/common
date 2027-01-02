module ircfiber.irc.config_observation;

import std.algorithm : sort;
import ircfiber.irc.config_evidence : EVIDENCE_FENCE_LUA;
import std.digest : toHexString;
import std.digest.sha : sha256Of;
import std.uuid : UUID, parseUUID;
import vibe.data.json : Json;
import vibe.db.redis.redis : RedisDatabase;
import ircfiber.irc.routing_policy : RoutingPolicyDocument, RoutingPolicyScope, routeToken;

struct EngineSettings {
    int priority, maxConnections;
    bool fallbackOnly;

    Json toJson() const {
        return Json(["priority": Json(priority), "maxConnections": Json(maxConnections),
                     "fallbackOnly": Json(fallbackOnly)]);
    }

    static EngineSettings parse(Json value, bool partial = false,
                                EngineSettings defaults = EngineSettings.init) {
        if (value.type != Json.Type.object || (!partial && value.length != 3))
            throw new Exception("Expected engine settings");
        foreach (string key, v; value) {
            switch (key) {
                case "priority": case "maxConnections":
                    if (v.type != Json.Type.int_ || v.get!long > int.max ||
                        v.get!long < (key == "priority" ? int.min : 0))
                        throw new Exception("Invalid engine setting range");
                    if (key == "priority") defaults.priority = v.get!int;
                    else defaults.maxConnections = v.get!int;
                    break;
                case "fallbackOnly":
                    if (v.type != Json.Type.bool_) throw new Exception("Expected boolean");
                    defaults.fallbackOnly = v.get!bool;
                    break;
                default: throw new Exception("Unknown engine setting");
            }
        }
        return defaults;
    }
}

private string fingerprint(Json parts) { return sha256Of(parts.toString()).toHexString.idup; }

/// Canonicalize presence separately from zero/false. An unmarked legacy row
/// must still compare equal across a change to JSON whitespace or key order.
string overrideFingerprint(Json settings) {
    if (settings.type == Json.Type.null_) return fingerprint(Json(null));
    auto parts = Json.emptyArray;
    foreach (key; ["priority", "maxConnections", "fallbackOnly"])
        parts ~= (key in settings) ? settings[key] : Json(null);
    return fingerprint(parts);
}

/// Revision is a separate signal, not a policy setting. The route order is
/// meaningful; the order of host rules and of administrative blocks is not.
void normalizePolicy(ref RoutingPolicyDocument doc) {
    doc.hosts.sort!((a, b) => a.host < b.host);
    doc.global.blockedRoutes.sort();
    foreach (ref h; doc.hosts) h.policy.blockedRoutes.sort();
}

string policyFingerprint(RoutingPolicyDocument doc) {
    // Don't reorder the caller's dynamic arrays when normalizing.
    doc.hosts = doc.hosts.dup;
    doc.global.blockedRoutes = doc.global.blockedRoutes.dup;
    foreach (ref h; doc.hosts) h.policy.blockedRoutes = h.policy.blockedRoutes.dup;
    normalizePolicy(doc);
    static Json scopeParts(const RoutingPolicyScope s) {
        auto order = Json.emptyArray, blocks = Json.emptyArray;
        foreach (r; s.order) order ~= Json(routeToken(r));
        foreach (r; s.blockedRoutes) blocks ~= Json(routeToken(r));
        return Json([s.inherit ? Json(null) : order, blocks]);
    }
    auto parts = Json([Json(doc.schema), scopeParts(doc.global)]);
    foreach (h; doc.hosts) parts ~= Json([Json(h.host), scopeParts(h.policy)]);
    return fingerprint(parts);
}

private bool uuidValid(string value) {
    try {
        const id = parseUUID(value[]);
        return id != UUID.init && id.toString() == value;
    } catch (Exception) { return false; }
}

private bool digestValid(string value) {
    import std.ascii : isHexDigit;
    if (value.length != 64) return false;
    foreach (char c; value) if (!isHexDigit(c)) return false;
    return true;
}

struct ConfigObservation {
    int schema; // zero is unsupported, not an acknowledgement
    string instanceId;
    long observedAtMs;
    string overrideState, overrideMarker, overrideDigest;
    EngineSettings bootDefaults, actual;
    long policyRevision;
    string policyDigest, policyReadState;

    Json toJson() const {
        return Json(["schema": Json(schema), "instanceId": Json(instanceId),
            "observedAtMs": Json(observedAtMs), "overrideState": Json(overrideState),
            "overrideMarker": Json(overrideMarker), "overrideDigest": Json(overrideDigest),
            "bootDefaults": bootDefaults.toJson(), "actual": actual.toJson(),
            "policyRevision": Json(policyRevision), "policyDigest": Json(policyDigest),
            "policyReadState": Json(policyReadState)]);
    }

    static ConfigObservation fromJson(Json j) {
        ConfigObservation result;
        try {
            if (j.type != Json.Type.object || j["schema"].type != Json.Type.int_ ||
                j["schema"].get!long != 1 || j["observedAtMs"].type != Json.Type.int_ ||
                j["policyRevision"].type != Json.Type.int_) return ConfigObservation.init;
            foreach (key; ["instanceId", "overrideState", "overrideMarker", "overrideDigest",
                           "policyDigest", "policyReadState"])
                if (j[key].type != Json.Type.string) return ConfigObservation.init;
            result.instanceId = j["instanceId"].get!string;
            result.observedAtMs = j["observedAtMs"].get!long;
            result.overrideMarker = j["overrideMarker"].get!string;
            result.overrideDigest = j["overrideDigest"].get!string;
            result.overrideState = j["overrideState"].get!string;
            result.policyRevision = j["policyRevision"].get!long;
            result.policyDigest = j["policyDigest"].get!string;
            result.policyReadState = j["policyReadState"].get!string;
            if (!uuidValid(result.instanceId) || result.observedAtMs <= 0 ||
                (result.overrideMarker.length && !uuidValid(result.overrideMarker))) return ConfigObservation.init;
            if (result.overrideState == "valid" || result.overrideState == "absent") {
                if (!digestValid(result.overrideDigest)) return ConfigObservation.init;
            } else if ((result.overrideState != "invalid" && result.overrideState != "unavailable") ||
                       result.overrideMarker.length || result.overrideDigest.length) return ConfigObservation.init;
            if (result.policyReadState == "valid") {
                if (!digestValid(result.policyDigest) || result.policyRevision < 0) return ConfigObservation.init;
            } else if (result.policyReadState != "unavailable" || result.policyDigest.length) return ConfigObservation.init;
            result.bootDefaults = EngineSettings.parse(j["bootDefaults"]);
            result.actual = EngineSettings.parse(j["actual"]);
            result.schema = 1;
            return result;
        } catch (Exception) { return ConfigObservation.init; }
    }
}

/// Exact bytes for native CAS, never an API projection. Empty values are
/// invalid in all three stores; Redis nil alone represents absence.
struct FleetRecord {
    string raw, marker;
    bool activated;
}

string fleetMarkerKey(string key) { return "irc:config:receipt:" ~ key; }

FleetRecord readFleetRecord(RedisDatabase db, string key, string activationKey = "") {
    import std.array : array;
    auto fields = db.eval!string(q"LUA
local raw = redis.pcall('GET', KEYS[1])
local marker = redis.pcall('GET', KEYS[2])
local activation = KEYS[3] ~= '' and redis.pcall('GET', KEYS[3])
if type(raw) == 'table' or type(marker) == 'table' or raw == '' or marker == ''
    or (activation and activation ~= '1') then return {'invalid'} end
return {raw or '', marker or '', activation or ''}
LUA", [key, fleetMarkerKey(key), activationKey], cast(string[])null).array;
    if (fields.length != 3 || (fields[1].length && !uuidValid(fields[1])))
        throw new InvalidFleetRecord();
    return FleetRecord(fields[0], fields[1], fields[2] == "1");
}

class InvalidFleetRecord : Exception { this() { super("Invalid stored configuration"); } }

struct EngineOverride {
    string state = "unavailable";
    FleetRecord record;
    Json settings;
    string digest;

    EngineSettings resolve(EngineSettings defaults) {
        if (state == "absent") return defaults;
        if (state != "valid") throw new InvalidFleetRecord();
        return EngineSettings.parse(settings, true, defaults);
    }
}

struct FleetMutation {
    FleetRecord expected;
    string operationId, fence;
    long deadlineMs;
    string instanceId;
}

/// Called only after all domain validation and CAS checks. Increment first:
/// a malformed epoch must fail before any setting can be written. Never rely
/// on an application clock or a previously acquired lease for an inverse.
enum FLEET_MUTATION_LUA = EVIDENCE_FENCE_LUA ~ q"LUA
local function admitFleetChange(operation, fence, deadline)
  if fence ~= '' then
    local owner, epoch = string.match(fence, '^([^|]+)|([^|]+)')
    local time = redis.call('TIME')
    local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
    if not owner or not epoch or redis.call('GET', 'irc:config:fence') ~= fence
        or redis.call('GET', 'irc:config:lease') ~= owner
        or redis.call('GET', 'irc:config:epoch') ~= epoch
        or now >= tonumber(deadline) then return false end
    if not configEvidenceValid(fence) then return false end
  end
  redis.call('INCR', 'irc:config:epoch')
  redis.call('DEL', 'irc:config:watch', 'irc:config:fence')
  redis.call('SETEX', 'irc:config:epoch:' .. operation, 1200, redis.call('GET', 'irc:config:epoch'))
  return true
end
LUA";
