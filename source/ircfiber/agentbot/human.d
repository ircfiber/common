/// Browser-approved human posts. The queue carries only a fresh, single-use
/// locator. Neither browser credentials nor the body enter Redis or its AOF.
module ircfiber.agentbot.human;

import std.algorithm : canFind;
import std.ascii : isAlphaNum, isDigit, toLower;
import std.conv : to;
import std.digest : LetterCase, toHexString;
import std.digest.sha : sha256Of;
import std.utf : validate;
import std.uuid : UUID;
import vibe.data.json : Json, parseJsonString;
import vibe.db.redis.redis : RedisDatabase;
import ircfiber.irc.routing_moves : CMD_QUEUE_MAX_ITEMS, CMD_QUEUE_TTL_SECONDS;
import ircfiber.redis.protocol : IRCCommand, RedisKeys;

enum HUMAN_TTL_MS = 30_000L;

bool humanUuid(string s) {
    if (s.length != 36) return false;
    try {
        const id = UUID(s);
        return id != UUID.init && id.toString() == s;
    } catch (Exception) { return false; }
}

string bodyDigest(string s) {
    auto hex = toHexString!(LetterCase.lower)(sha256Of(s));
    return hex[].idup;
}

bool humanMsgid(string s) {
    if (!s.length || s.length > 128) return false;
    foreach (char c; s) if (c <= ' ' || c >= 127 || c == ';' || c == ':' || c == ',' || c == '\\') return false;
    return true;
}

bool humanBody(string s) {
    if (!s.length || s.length > 500) return false;
    try validate(s); catch (Exception) return false;
    bool nonspace;
    foreach (char c; s) {
        if (c < ' ' || c == 127) return false;
        if (c != ' ') nonspace = true;
    }
    return nonspace && !s.canFind!((a, b) => toLower(a) == b)("!mls1:")
        && !s.canFind!((a, b) => toLower(a) == b)("!pgp1:");
}

private bool identifier(string s) {
    if (!s.length || s.length > 128) return false;
    foreach (char c; s) if (!isAlphaNum(c) && c != '-' && c != '_') return false;
    return true;
}

private string field(Json j, string name) {
    return j[name].type == Json.Type.string ? j[name].get!string : "";
}

/// Parse the private request (browser=true), or the credential-free Redis
/// envelope. Only a projection of the validated fields goes to /human/check.
struct HumanReference {
    string operationId, userId, networkId, epoch, account, accountId, channel, grantId, kind, reply, textSha256;
    long grantRevision, expires;

    bool live(long now) const { return expires > now && expires <= now + HUMAN_TTL_MS; }

    static bool parse(Json j, long now, bool browser, out HumanReference ref_) {
        if (j.type != Json.Type.object) return false;
        foreach (key, _; j.byKeyValue) {
            switch (key) {
                case "operationId", "userId", "networkId", "epoch", "account", "accountId", "channel",
                     "grantId", "kind", "reply", "grantRevision", "expires": break;
                case "text", "sessionId": if (!browser) return false; break;
                case "textSha256": if (browser) return false; break;
                default: return false;
            }
        }
        with (ref_) {
            operationId = field(j, "operationId"); userId = field(j, "userId");
            networkId = field(j, "networkId"); epoch = field(j, "epoch");
            if (!humanUuid(operationId) || !humanUuid(userId) || !humanUuid(networkId) || !humanUuid(epoch)) return false;
            account = field(j, "account"); accountId = field(j, "accountId");
            if (!account.length || account.length > 32 || !accountId.length || accountId[0] == '0'
                    || accountId.length > 20 || (accountId.length == 20 && accountId > "18446744073709551615")) return false;
            foreach (char c; accountId) if (!isDigit(c)) return false;
            foreach (char c; account) if (!isAlphaNum(c) && !"[]\\`_^{|}-".canFind(c)) return false;
            channel = field(j, "channel"); kind = field(j, "kind"); reply = field(j, "reply");
            if (("reply" in j || kind == "answer") && !humanMsgid(reply)) return false;
            if (kind == "handoff") {
                if (channel != "AgentBot") return false;
            } else {
                if ((kind != "answer" && kind != "post") || channel.length < 2 || channel.length > 64 || channel[0] != '#') return false;
                foreach (char c; channel) if (c <= ' ' || c == ',' || c == ':' || c == 127) return false;
            }
            grantId = field(j, "grantId");
            if (!identifier(grantId) || j["grantRevision"].type != Json.Type.int_ || j["expires"].type != Json.Type.int_) return false;
            grantRevision = j["grantRevision"].get!long; expires = j["expires"].get!long;
            if (grantRevision <= 0 || grantRevision > 9_007_199_254_740_991L || !live(now)) return false;
            if (browser) {
                const sid = field(j, "sessionId");
                if (!sid.length || sid.length > 256 || !humanBody(field(j, "text"))) return false;
                textSha256 = bodyDigest(field(j, "text"));
            } else {
                textSha256 = field(j, "textSha256");
                if (textSha256.length != 64) return false;
                foreach (char c; textSha256) if (!isDigit(c) && (c < 'a' || c > 'f')) return false;
            }
        }
        return true;
    }

    Json check() const {
        auto j = Json(["operationId": Json(operationId), "userId": Json(userId), "networkId": Json(networkId),
            "epoch": Json(epoch), "account": Json(account), "accountId": Json(accountId), "channel": Json(channel),
            "grantId": Json(grantId), "kind": Json(kind), "grantRevision": Json(grantRevision),
            "expires": Json(expires), "textSha256": Json(textSha256)]);
        if (reply.length) j["reply"] = Json(reply);
        return j;
    }
}

private string payloadKey(string locator) { return "irc:agentbot:human:payload:" ~ locator; }
private string originKey(string op) { return "irc:agentbot:human:op:" ~ op; }

/// The general queue trims its tail on overflow. This admission must instead
/// reject a full list: reporting pending for a discarded operation is unsafe.
bool queueHuman(RedisDatabase db, string server, string locator, const ref HumanReference p, long now) {
    if (!p.live(now) || !server.length || !humanUuid(locator)) return false;
    auto cmd = IRCCommand("agentbot_msg");
    cmd.userId = p.userId;
    cmd.label = locator;
    cmd.timestampMs = now;
    cmd.deadlineMs = p.expires;
    auto r = db.eval!long(q"LUA
if redis.call('HGET', KEYS[1], ARGV[1]) ~= ARGV[2] or redis.call('EXISTS', KEYS[2]) ~= 0
    or redis.call('LLEN', KEYS[3]) >= tonumber(ARGV[3]) then return 0 end
if not redis.call('SET', KEYS[4], ARGV[4], 'NX', 'PX', ARGV[5]) then return 0 end
if not redis.call('SET', KEYS[5], ARGV[6], 'NX', 'PX', ARGV[7]) then return 0 end
redis.call('RPUSH', KEYS[3], ARGV[8])
redis.call('EXPIRE', KEYS[3], ARGV[9])
return 1
LUA", [RedisKeys.networkAssignments(), RedisKeys.routingMove(p.networkId), RedisKeys.cmd(server, p.networkId),
        originKey(p.operationId), payloadKey(locator)], [p.networkId, server, CMD_QUEUE_MAX_ITEMS.to!string,
        locator, HUMAN_TTL_MS.to!string, p.check().toString(), (p.expires - now).to!string,
        cmd.toJson().toString(), CMD_QUEUE_TTL_SECONDS.to!string]);
    return !r.empty && r.front == 1;
}

/// Burn the capability even when the current owner or route no longer matches.
bool takeHuman(RedisDatabase db, string server, string network, string owner, const ref IRCCommand cmd,
        long now, out HumanReference p) {
    if (!humanUuid(cmd.label) || !humanUuid(network) || cmd.cmd != "agentbot_msg") return false;
    auto r = db.eval!string(q"LUA
local payload = redis.call('GET', KEYS[1])
if not payload then return '' end
redis.call('DEL', KEYS[1])
if redis.call('HGET', KEYS[2], ARGV[1]) ~= ARGV[2] or redis.call('EXISTS', KEYS[3]) ~= 0 then return '' end
return payload
LUA", [payloadKey(cmd.label), RedisKeys.networkAssignments(), RedisKeys.routingMove(network)], [network, server]);
    if (r.empty || !r.front.length || !owner.length || cmd.userId != owner || cmd.text.length || cmd.tags.length
            || cmd.channel.length || cmd.target.length || cmd.bncPayload.length || cmd.timestampMs > now
            || cmd.deadlineMs <= now || cmd.timestampMs < now - HUMAN_TTL_MS) return false;
    return HumanReference.parse(parseJsonString(r.front), now, false, p) && p.networkId == network
        && p.userId == owner && p.expires == cmd.deadlineMs;
}

/// Final Redis fence after a potentially yielding controller check.
bool humanRoute(RedisDatabase db, string server, string locator, const ref HumanReference p) {
    auto r = db.eval!long(q"LUA
if redis.call('GET', KEYS[1]) == ARGV[1] and redis.call('HGET', KEYS[2], ARGV[2]) == ARGV[3]
    and redis.call('EXISTS', KEYS[3]) == 0 then return 1 end
return 0
LUA", [originKey(p.operationId), RedisKeys.networkAssignments(), RedisKeys.routingMove(p.networkId)],
        [locator, p.networkId, server]);
    return !r.empty && r.front == 1;
}
