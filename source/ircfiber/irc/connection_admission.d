/// One atomic ledger shared by IRC engines and the gateway's health checks.
/// Each network's hash contains only its current sockets and outstanding dials.
module ircfiber.irc.connection_admission;

import ircfiber.irc.connection_limits;
import ircfiber.irc.ban_classify : isBanError, isConnectionLimit;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.storage.redis : RedisStorage;
import std.conv : to;
import std.exception : enforce;
import std.uuid : randomUUID;
import vibe.data.json : Json, parseJsonString;

struct ConnectionLease {
    string network, exit, id, token, owner;
}

private enum clockLua = `
local t = redis.call('TIME')
local now = t[1]*1000 + math.floor(t[2]/1000)
local expiry = now + 180000
`;

// same() is sameAddress(). activeLimits() returns the learned limits still in
// force, by exit address. An engine from before there was one per address knows
// a single limit, at the rule's own exit. It keeps `limits` as it found it, so
// after a rollback the newest limit is missing there.
private enum limitsLua = `
local function same(a,b)
  return a == b or a == string.gsub(b,'/ipv[46]$','') or b == string.gsub(a,'/ipv[46]$','')
end
local function activeLimits(rule)
  local active, listed = {}, rule.learnedUntilMs <= now
  for exit,l in pairs(rule.limits or {}) do
    if l.untilMs > now then active[exit] = l end
    if l.untilMs == rule.learnedUntilMs then listed = true end
  end
  local exit = rule.exit or ''
  if not listed and not (active[exit] and active[exit].limit <= rule.limit) then
    active[exit] = {limit=rule.limit,untilMs=rule.learnedUntilMs}
  end
  return active
end
-- A synthetic login can pause the whole network. Give it a month of
-- quiet after a refusal, even when no single IP could be identified.
local function recentRefusal(rule)
  return rule.blockedUntilMs > 0 and rule.blockedUntilMs + 30*86400000 > now
end
`;

// Claim only after looking at *all* leases, including pending registrations.
// A new engine adopts a proven holder socket even when a limit was lowered.
// Its fresh token fences late release and renewal by the previous engine.
private enum changeLua = clockLua ~ limitsLua ~ `
local op,network,route,id,token,owner = unpack(ARGV)
local cap = tonumber(ARGV[7])
local function put()
  redis.call('HSET',KEYS[1],id,cjson.encode({route=route,token=token,owner=owner,expires=expiry}))
  redis.call('PEXPIRE',KEYS[1],180000)
  return 'ok'
end
if op == 'adopt' then return put() end
local previous = redis.call('HGET',KEYS[1],id)
local ours = previous and cjson.decode(previous).token == token
if op == 'release' then
  if ours then redis.call('HDEL',KEYS[1],id) end
  return 'ok'
end
local raw = redis.call('HGET',KEYS[2],network)
local rule = raw and cjson.decode(raw) or {blockedUntilMs=0,learnedUntilMs=0,limit=0}
local limits = activeLimits(rule)
if id == 'probe' and op ~= 'refuse' and (recentRefusal(rule) or next(limits)) then return 'blocked' end
for exit,l in pairs(limits) do
  if same(exit,route) then cap = math.min(cap,l.limit) end
end
if op == 'check' then
  if not ours or cjson.decode(previous).expires <= now then return 'lost' end
  if rule.blockedUntilMs > now then return 'blocked' end
  -- A holder socket can be adopted between reservation and NICK/USER.
  if id == 'probe' and redis.call('HLEN',KEYS[1]) > 1 then return 'full' end
  return 'ok'
end
local used, others, duplicate, probing = 0,0,false,false
local members = redis.call('HGETALL',KEYS[1])
for i=1,#members,2 do
  local a = cjson.decode(members[i+1])
  if a.expires <= now then redis.call('HDEL',KEYS[1],members[i])
  else
    if same(a.route,route) then used = used+1 end
    if a.route == route and members[i] ~= id then others = others+1 end
    if members[i] == id or (owner ~= '' and a.owner == owner) then duplicate = true end
    if members[i] == 'probe' then probing = true end
  end
end
if op == 'refuse' then
  local hold = tonumber(ARGV[8])
  if now+hold >= rule.blockedUntilMs then
    rule.blockedUntilMs = now+hold
    rule.exit = route
  end
  if ARGV[9] == '1' then
    if ours then
      -- Only connections known to be on this address prove how many it takes.
      rule.limit = math.max(1,math.min(cap,others))
      rule.learnedUntilMs = now+7*86400000
      limits[route] = {limit=rule.limit,untilMs=rule.learnedUntilMs}
    end
  elseif others == 0 and string.find(route,'/ipv[46]$') then
    -- A ban on the address, or it would have ended the others there. Whoever
    -- connects first after the pause must not run into it again.
    limits[route] = {limit=0,untilMs=now+30*86400000}
  end
  rule.limits = limits
  redis.call('HSET',KEYS[2],network,cjson.encode(rule))
  return 'ok'
end
if rule.blockedUntilMs > now then return 'blocked' end
if duplicate then return 'duplicate' end
if cap == 0 then return 'banned' end
if probing or used >= cap or (id == 'probe' and redis.call('HLEN',KEYS[1]) > 0) then return 'full' end
return put()
`;

private string change(RedisStorage redis, const ref ConnectionLease lease, string op,
        int limit = defaultExitLimit, long holdMs = 0, bool learn = false) {
    auto result = redis.getDb().eval!string(changeLua,
        [RedisKeys.connectionLeases(lease.network), RedisKeys.connectionHolds()],
        [op, lease.network, lease.exit, lease.id, lease.token, lease.owner, limit.to!string,
         holdMs.to!string, learn ? "1" : "0"]);
    enforce(!result.empty, "Missing connection admission result");
    return result.front.idup;
}

/// "ok", or why not: "blocked" (the network is paused), "duplicate" (this person
/// is connected), "banned" (this address, see recordRefusal) or "full".
string claimConnection(RedisStorage redis, ref ConnectionLease lease, int limit, bool adopt = false) {
    enforce(lease.network.length && lease.exit.length && lease.id.length && limit > 0,
        "Incomplete connection admission request");
    if (singleBouncerLogin(lease.network)) enforce(lease.owner.length, "Missing bouncer owner");
    else lease.owner = "";
    lease.exit = budgetExit(lease.exit);
    lease.token = randomUUID().toString();
    const result = change(redis, lease, adopt ? "adopt" : "claim", limit);
    if (result != "ok") lease.token = null;
    return result;
}

bool stillAdmitted(RedisStorage redis, const ref ConnectionLease lease) {
    return change(redis, lease, "check") == "ok";
}

void releaseConnection(RedisStorage redis, const ref ConnectionLease lease) {
    if (lease.token.length) change(redis, lease, "release");
}

/// Confirmed blocks pause new dials on *every* server and exit of this IRC
/// network. A capacity rejection is not permission to retry on another IP.
/// A banned address gets no connection to this network for 30 days.
long recordRefusal(RedisStorage redis, const ref ConnectionLease lease, string text, int limit) {
    const learn = isConnectionLimit(text);
    const duration = isBanError(text) || !learn ? 86_400_000L : 1_800_000L;
    change(redis, lease, "refuse", limit, duration, learn);
    return duration;
}

/// An empty token means skip, not a failed probe. A test login requires
/// an idle network, not just an idle exit, and no recent refusal.
ConnectionLease reserveProbe(RedisStorage redis, string host, string exit) {
    const network = ircNetworkOf(host);
    if (!network.length || protectedNetwork(network) || !exit.length) return ConnectionLease.init;
    auto lease = ConnectionLease(network, exit, "probe");
    claimConnection(redis, lease, defaultExitLimit);
    return lease;
}

// One bounded pass per heartbeat, not one Redis round trip per socket. Never
// overwrite a different token on renewal. Return the unexpired rules as part
// of the same operation, including blocked networks with no remaining users.
private enum heartbeatLua = clockLua ~ limitsLua ~ `
for i=2,#KEYS do
  local p=(i-2)*4+1
  local id,token,route,owner=unpack(ARGV,p,p+3)
  local v=redis.call('HGET',KEYS[i],id)
  if not v or cjson.decode(v).token == token then
    redis.call('HSET',KEYS[i],id,cjson.encode({route=route,token=token,owner=owner,expires=expiry}))
    redis.call('PEXPIRE',KEYS[i],180000)
  end
end
local rules = redis.call('HGETALL',KEYS[1])
local active = {}
for i=1,#rules,2 do
  local r=cjson.decode(rules[i+1])
  r.limits = activeLimits(r)
  if r.blockedUntilMs > now or next(r.limits) then
    active[rules[i]] = r
  elseif not recentRefusal(r) then
    redis.call('HDEL',KEYS[1],rules[i])
  end
end
return cjson.encode(active)
`;

Json refreshConnectionLeases(RedisStorage redis, const(ConnectionLease)[] leases) {
    string[] keys = [RedisKeys.connectionHolds()];
    string[] args;
    foreach (ref lease; leases) {
        keys ~= RedisKeys.connectionLeases(lease.network);
        args ~= lease.id;
        args ~= lease.token;
        args ~= lease.exit;
        args ~= lease.owner;
    }
    auto result = redis.getDb().eval!string(heartbeatLua, keys, args);
    enforce(!result.empty, "Missing connection limits heartbeat");
    return parseJsonString(result.front.idup);
}
