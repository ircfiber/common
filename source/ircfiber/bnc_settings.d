module ircfiber.bnc_settings;

import std.typecons : tuple;
import vibe.data.json;
import ircfiber.models.network : IrcCaseMapping;

/// Typed per-scope hosted-module settings shared by the account record
/// (`UserPreferences.bncModules`) and the per-network record
/// (`NetworkConfig.bncModules`).
///
/// Storage only: one `loaded` flag per module plus bounded per-module
/// arguments and rules. Scope policy (which modules may load at which
/// scope), admission, command routing and automation live in the BNC and
/// engine layers; a bound network instance takes precedence over the
/// account default per module. The `controlpanel` and `perform` built-ins
/// keep their legacy fields (`bncControlPanelEnabled`,
/// `bncUserPerformLoaded`/`bncUserPerformCommands`, `bncPerformState`) and
/// are intentionally NOT duplicated here.
///
/// Deliberately NOT stored here (never persist these):
/// - notes content or the away-message inbox (separate private stores),
/// - private keys or certificate material (sealed credential store only),
/// - server passwords, channel keys or raw scripts.
///
/// Integration API for the service layer:
/// - `enabled(name)` / `setEnabled(name, value)` — load flags over the
///   closed `BNC_MODULE_NAMES` set; unknown names read `false` / return
///   `false`, never throw.
/// - `loadedModuleNames()` — enabled names in `BNC_MODULE_NAMES` order.
/// - `validate()` — re-checks every bound; call after programmatic edits.
/// - `bumpRevision()` — saturating revision bump for field-scoped CAS.
/// - `toJson()` / `fromJson()` — wire form; absent modules and a missing
///   top-level value both decode to `init` (nothing enabled). Malformed
///   types, unknown modules/fields and unbounded data throw.
///
/// Bounds: at most `BNC_MODULE_MAX_RULES` rules or `BNC_MODULE_MAX_MASKS`
/// masks per list module, text capped at `BNC_MODULE_MAX_TEXT` bytes
/// (names at `BNC_MODULE_MAX_NAME`, masks at `BNC_MODULE_MAX_MASK`) and
/// every number range-checked.

/// Only modules with typed settings. Legacy perform and controlpanel
/// have their own persisted fields.
immutable string[] BNC_MODULE_NAMES = () {
    string[] names;
    static foreach (entry; BNC_MODULE_MEMBERS) names ~= entry[0];
    return names;
}();

/// Most rules or entries any single list module may hold.
enum size_t BNC_MODULE_MAX_RULES = 32;
/// Most masks or verified accounts any single grant module may hold.
enum size_t BNC_MODULE_MAX_MASKS = 32;
/// Longest free text (expansions, reasons, messages) in bytes.
enum size_t BNC_MODULE_MAX_TEXT = 400;
/// Longest alias name in bytes.
enum size_t BNC_MODULE_MAX_NAME = 32;
/// Longest hostmask or account pattern in bytes.
enum size_t BNC_MODULE_MAX_MASK = 128;

/// Most per-message EIDs retained by one awaystore inbox view list.
enum size_t BNC_AWAYSTORE_MAX_EIDS = 200;

/// Most device clients any single device module may track.
enum size_t BNC_DEVICE_MAX_CLIENTS = 32;
/// Most buffer lines per device override (`-1` inherits).
enum int BNC_DEVICE_LINES_MAX = 1000;
/// Most per-device/global timelimit seconds (30 days); `-1` unset.
enum int BNC_DEVICE_TIMELIMIT_MAX = 2_592_000;
/// Longest device client identifier in bytes (matches `user@clientid` grammar).
enum size_t BNC_DEVICE_CLIENT_MAX = 64;

/// True for `[A-Za-z0-9_.:-]`, matching the bouncer `user@clientid` grammar.
bool isDeviceClientId(const(char)[] id) @safe pure nothrow @nogc {
    if (!id.length || id.length > BNC_DEVICE_CLIENT_MAX) return false;
    foreach (char c; id) {
        const ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

private void enforceDeviceClientId(const(char)[] id, string what = "client") {
    import std.exception : enforce;
    enforce(isDeviceClientId(id), "Invalid " ~ what ~ " identifier");
}

/// Wire name → struct member. Only `alias` differs (`alias` is a keyword).
private enum BNC_MODULE_MEMBERS = [
    tuple("notes", "notes"),
    tuple("alias", "aliasModule"),
    tuple("watch", "watch"),
    tuple("clientnotify", "clientnotify"),
    tuple("simple_away", "simpleAway"),
    tuple("autoreply", "autoreply"),
    tuple("awaystore", "awaystore"),
    tuple("autoattach", "autoattach"),
    tuple("flooddetach", "flooddetach"),
    tuple("stickychan", "stickychan"),
    tuple("kickrejoin", "kickrejoin"),
    tuple("keepnick", "keepnick"),
    tuple("autocycle", "autocycle"),
    tuple("autovoice", "autovoice"),
    tuple("autoop", "autoop"),
    tuple("block_motd", "blockMotd"),
    tuple("missingmotd", "missingmotd"),
    tuple("modules_online", "modulesOnline"),
    tuple("disconkick", "disconkick"),
    tuple("stripcontrols", "stripcontrols"),
    tuple("ctcpflood", "ctcpflood"),
    tuple("clearbufferonmsg", "clearbufferonmsg"),
    tuple("chanfilter", "chanfilter"),
    tuple("clientbuffer", "clientbuffer"),
    tuple("playback", "playback"),
];

private void rejectUnknownFields(Json j, scope const string[] known, string what) {
    import std.algorithm.searching : canFind;
    import std.exception : enforce;
    foreach (string key, value; j)
        enforce(known.canFind(key), "Unknown " ~ what ~ " setting: " ~ key);
}

private bool readFlag(Json j, string key) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.bool_, "Invalid " ~ key ~ " flag");
        return v.get!bool;
    }
    return false;
}

private bool readFlagDefault(Json j, string key, bool fallback) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.bool_, "Invalid " ~ key ~ " flag");
        return v.get!bool;
    }
    return fallback;
}

private string readText(Json j, string key, size_t maxBytes) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.string, "Invalid " ~ key);
        enforce(v.get!string.length <= maxBytes, key ~ " too long");
        return v.get!string;
    }
    return "";
}

private uint readUint(Json j, string key, uint max) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.int_, "Invalid " ~ key);
        const n = v.get!long;
        enforce(n >= 0 && n <= max, key ~ " out of range");
        return cast(uint) n;
    }
    return 0;
}

/// One alias expansion: ordered, positional/optional arguments are
/// substituted (`%1%`, `%?2%`, `%3+%`) and the resulting lines run through
/// the command admission path. Reserved verbs, control injection and auth
/// payloads are rejected by `ircfiber.bnc.personal`, not here.
///
/// `expansion` holds one IRC line per `\n`-separated row: no blank rows,
/// each within one wire frame. A blank expansion is a placeholder with no
/// actions yet; invoking it expands to nothing.
struct BncAliasRule {
    string name;
    string expansion;

    Json toJson() const {
        return Json(["name": Json(name), "expansion": Json(expansion)]);
    }

    static BncAliasRule fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid alias rule");
        rejectUnknownFields(j, ["name", "expansion"], "alias rule");
        BncAliasRule r;
        r.name = readText(j, "name", BNC_MODULE_MAX_NAME);
        r.expansion = readText(j, "expansion", BNC_MODULE_MAX_TEXT);
        r.validate();
        return r;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(name.length > 0 && name.length <= BNC_MODULE_MAX_NAME, "Invalid alias name");
        foreach (char c; name)
            enforce(c > 0x20 && c != 0x7f, "Invalid alias name");
        enforce(expansion.length <= BNC_MODULE_MAX_TEXT, "Invalid alias expansion");
        if (!expansion.length) return;
        size_t start;
        bool any;
        foreach (i; 0 .. expansion.length + 1) {
            if (i < expansion.length && expansion[i] != '\n') {
                enforce(expansion[i] >= 0x20 && expansion[i] != 0x7f, "Invalid alias expansion");
                continue;
            }
            const line = expansion[start .. i];
            enforce(line.length > 0 && line.length <= 510, "Invalid alias expansion");
            any = true;
            start = i + 1;
        }
        enforce(any, "Invalid alias expansion");
    }
}

/// One watch entry: notify the owner privately on matching message text,
/// minus exceptions. `pattern` matches message text and `except` carves
/// text back out; `hostMask` matches `nick!ident@host`; `sources` lists
/// channel/query origins with `!` negation. `disabled` keeps the entry
/// without deleting it; the detached flags limit delivery to detached
/// contexts. Results stay private to the owner, never forwarded publicly.
struct BncWatchRule {
    string pattern;
    string except;
    string hostMask = "*!*@*";
    string sources = "";
    bool disabled;
    bool detachedClientOnly;
    bool detachedChannelOnly;

    Json toJson() const {
        auto j = Json(["pattern": Json(pattern)]);
        if (except.length) j["except"] = Json(except);
        if (hostMask != BncWatchRule.init.hostMask) j["hostMask"] = Json(hostMask);
        if (sources.length) j["sources"] = Json(sources);
        if (disabled) j["disabled"] = Json(disabled);
        if (detachedClientOnly) j["detachedClientOnly"] = Json(detachedClientOnly);
        if (detachedChannelOnly) j["detachedChannelOnly"] = Json(detachedChannelOnly);
        return j;
    }

    static BncWatchRule fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid watch rule");
        rejectUnknownFields(j, ["pattern", "except", "hostMask", "sources",
            "disabled", "detachedClientOnly", "detachedChannelOnly"], "watch rule");
        BncWatchRule r;
        r.pattern = readText(j, "pattern", BNC_MODULE_MAX_MASK);
        r.except = readText(j, "except", BNC_MODULE_MAX_MASK);
        const host = readText(j, "hostMask", BNC_MODULE_MAX_MASK);
        if (host.length) r.hostMask = host;
        r.sources = readText(j, "sources", BNC_MODULE_MAX_TEXT);
        r.disabled = readFlag(j, "disabled");
        r.detachedClientOnly = readFlag(j, "detachedClientOnly");
        r.detachedChannelOnly = readFlag(j, "detachedChannelOnly");
        r.validate();
        return r;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(pattern.length > 0 && pattern.length <= BNC_MODULE_MAX_MASK,
            "Invalid watch pattern");
        enforce(except.length <= BNC_MODULE_MAX_MASK, "Invalid watch exception");
        enforce(hostMask.length > 0 && hostMask.length <= BNC_MODULE_MAX_MASK,
            "Invalid watch host mask");
        enforce(sources.length <= BNC_MODULE_MAX_TEXT, "Invalid watch sources");
    }
}

/// Private notes store metadata only — content lives in its own store.
struct BncNotesSettings {
    bool loaded;
    bool replayOnLogin = true;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (replayOnLogin != BncNotesSettings.init.replayOnLogin)
            j["replayOnLogin"] = Json(replayOnLogin);
        return j;
    }

    static BncNotesSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid notes settings");
        rejectUnknownFields(j, ["loaded", "replayOnLogin"], "notes");
        BncNotesSettings s;
        s.loaded = readFlag(j, "loaded");
        s.replayOnLogin = readFlagDefault(j, "replayOnLogin", true);
        return s;
    }

    void validate() const {}
}

struct BncAliasSettings {
    bool loaded;
    BncAliasRule[] rules;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (rules.length) {
            auto rows = Json.emptyArray;
            foreach (ref r; rules) rows ~= r.toJson();
            j["rules"] = rows;
        }
        return j;
    }

    static BncAliasSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid alias settings");
        rejectUnknownFields(j, ["loaded", "rules"], "alias");
        BncAliasSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "rules" in j) {
            enforce(v.type == Json.Type.array, "Invalid alias rules");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many alias rules");
            foreach (row; *v) s.rules ~= BncAliasRule.fromJson(row);
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(rules.length <= BNC_MODULE_MAX_RULES, "Too many alias rules");
        foreach (ref r; rules) r.validate();
    }
}

struct BncWatchSettings {
    bool loaded;
    BncWatchRule[] rules;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (rules.length) {
            auto rows = Json.emptyArray;
            foreach (ref r; rules) rows ~= r.toJson();
            j["rules"] = rows;
        }
        return j;
    }

    static BncWatchSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid watch settings");
        rejectUnknownFields(j, ["loaded", "rules"], "watch");
        BncWatchSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "rules" in j) {
            enforce(v.type == Json.Type.array, "Invalid watch rules");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many watch rules");
            foreach (row; *v) s.rules ~= BncWatchRule.fromJson(row);
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(rules.length <= BNC_MODULE_MAX_RULES, "Too many watch rules");
        foreach (ref r; rules) r.validate();
    }
}

/// Hosted awaystore inbox metadata only — message content is never
/// duplicated here. Reads use the permitted DM/query history view (time,
/// EID and retention cutoffs), so there is no second archive to retain,
/// expire or delete. Differences from ZNC: no load-time passphrase, no
/// `-notimer`/`-timer` load args, no `Pass`/`Save` encrypted file and no
/// channel capture unless `includeChannels` is set; `idleSeconds` only
/// labels the capture window and never drives AWAY state (that stays with
/// simple_away). Owned by inbox.d; the top-level `.awaystore` member and
/// wire name are wired by the catalog owner.
struct BncAwaystoreSettings {
    bool loaded;
    /// Inactivity capture window in seconds; 0 disables the timer.
    uint idleSeconds;
    /// Capture channel mentions as well as direct/query messages.
    bool includeChannels;
    /// Replay unread inbox lines on login.
    bool replayOnLogin = true;
    /// Per-message read marks (EIDs, insertion-capped at
    /// `BNC_AWAYSTORE_MAX_EIDS`); unread means absent here and in
    /// `deletedEids`, so reading one message never consumes earlier unread.
    long[] readEids;
    /// Per-message deletes (EIDs, insertion-capped); hidden from list and
    /// replay but still archived. Deletion never advances a read watermark.
    long[] deletedEids;
    /// Wall-clock ms before which inbox rows are forgotten by Clear.
    long clearedTs;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (idleSeconds) j["idleSeconds"] = Json(cast(long) idleSeconds);
        if (includeChannels) j["includeChannels"] = Json(includeChannels);
        if (replayOnLogin != BncAwaystoreSettings.init.replayOnLogin)
            j["replayOnLogin"] = Json(replayOnLogin);
        if (readEids.length) j["readEids"] = eidsToJson(readEids);
        if (deletedEids.length) j["deletedEids"] = eidsToJson(deletedEids);
        if (clearedTs) j["clearedTs"] = Json(clearedTs);
        return j;
    }

    static BncAwaystoreSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid awaystore settings");
        rejectUnknownFields(j, ["loaded", "idleSeconds", "includeChannels", "replayOnLogin",
            "readEids", "deletedEids", "clearedTs"], "awaystore");
        BncAwaystoreSettings s;
        s.loaded = readFlag(j, "loaded");
        s.idleSeconds = readUint(j, "idleSeconds", 86_400);
        s.includeChannels = readFlag(j, "includeChannels");
        s.replayOnLogin = readFlagDefault(j, "replayOnLogin", true);
        s.readEids = readEidList(j, "readEids");
        s.deletedEids = readEidList(j, "deletedEids");
        if (auto v = "clearedTs" in j) {
            enforce(v.type == Json.Type.int_, "Invalid clearedTs");
            s.clearedTs = v.get!long;
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(idleSeconds <= 86_400, "idleSeconds out of range");
        enforce(readEids.length <= BNC_AWAYSTORE_MAX_EIDS, "Too many readEids");
        enforce(deletedEids.length <= BNC_AWAYSTORE_MAX_EIDS, "Too many deletedEids");
        foreach (eid; readEids) enforce(eid > 0, "Invalid readEids entry");
        foreach (eid; deletedEids) enforce(eid > 0, "Invalid deletedEids entry");
        enforce(clearedTs >= 0, "clearedTs out of range");
    }
}

private Json eidsToJson(const long[] eids) {
    auto rows = Json.emptyArray;
    foreach (eid; eids) rows ~= Json(eid);
    return rows;
}

private long[] readEidList(Json j, string key) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.array, "Invalid " ~ key);
        enforce(v.length <= BNC_AWAYSTORE_MAX_EIDS, "Too many " ~ key);
        long[] out_;
        foreach (entry; *v) {
            enforce(entry.type == Json.Type.int_ && entry.get!long > 0, "Invalid " ~ key ~ " entry");
            out_ ~= entry.get!long;
        }
        return out_;
    }
    return null;
}

struct BncClientNotifySettings {
    bool loaded;
    bool onAttach = true;
    bool onDetach = true;
    /// Delivery style: "message" (private status message) or "notice".
    /// "off" disables both directions without touching the toggles.
    string method = "message";

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (onAttach != BncClientNotifySettings.init.onAttach) j["onAttach"] = Json(onAttach);
        if (onDetach != BncClientNotifySettings.init.onDetach) j["onDetach"] = Json(onDetach);
        if (method != BncClientNotifySettings.init.method) j["method"] = Json(method);
        return j;
    }

    static BncClientNotifySettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid clientnotify settings");
        rejectUnknownFields(j, ["loaded", "onAttach", "onDetach", "method"], "clientnotify");
        BncClientNotifySettings s;
        s.loaded = readFlag(j, "loaded");
        s.onAttach = readFlagDefault(j, "onAttach", true);
        s.onDetach = readFlagDefault(j, "onDetach", true);
        if (auto v = "method" in j) {
            enforce(v.type == Json.Type.string, "Invalid method");
            s.method = v.get!string;
        } else {
            s.method = "message";
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(method == "message" || method == "notice" || method == "off", "Invalid method");
    }
}

/// Last-client away driver (the single AWAY writer alongside the default
/// closed-state policy). `delaySeconds` is the ZNC `SetTimer` wait before
/// marking away after the last client leaves: 0 disables the wait and acts
/// on the first confirmed sample, otherwise it wins over the legacy
/// `idleMinutes` fallback (kept for stored state; minutes, 0 = unset, and
/// never the awaystore inbox window owned by inbox.d). A fresh record with
/// both unset acts on the first confirmed sample. `minClients` (0/1 = one
/// client keeps you present, max 16) counts live lease members. Owned by
/// presence_rules.d; only `reason`/`idleMinutes` predate this change.
struct BncSimpleAwaySettings {
    bool loaded;
    string reason;
    uint idleMinutes;
    uint delaySeconds;
    uint minClients;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (reason.length) j["reason"] = Json(reason);
        if (idleMinutes) j["idleMinutes"] = Json(cast(long) idleMinutes);
        if (delaySeconds) j["delaySeconds"] = Json(cast(long) delaySeconds);
        if (minClients) j["minClients"] = Json(cast(long) minClients);
        return j;
    }

    static BncSimpleAwaySettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid simple_away settings");
        rejectUnknownFields(j, ["loaded", "reason", "idleMinutes", "delaySeconds", "minClients"],
            "simple_away");
        BncSimpleAwaySettings s;
        s.loaded = readFlag(j, "loaded");
        s.reason = readText(j, "reason", BNC_MODULE_MAX_TEXT);
        s.idleMinutes = readUint(j, "idleMinutes", 1440);
        s.delaySeconds = readUint(j, "delaySeconds", 86_400);
        s.minClients = readUint(j, "minClients", 16);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(reason.length <= BNC_MODULE_MAX_TEXT, "reason too long");
        enforce(idleMinutes <= 1440, "idleMinutes out of range");
        enforce(delaySeconds <= 86_400, "delaySeconds out of range");
        enforce(minClients <= 16, "minClients out of range");
    }
}

/// Auto-reply while actually away, rate-limited per sender by the
/// automation layer. No inbox here: see the awaystore note above.
struct BncAutoreplySettings {
    bool loaded;
    string message;
    uint cooldownSeconds;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (message.length) j["message"] = Json(message);
        if (cooldownSeconds) j["cooldownSeconds"] = Json(cast(long) cooldownSeconds);
        return j;
    }

    static BncAutoreplySettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autoreply settings");
        rejectUnknownFields(j, ["loaded", "message", "cooldownSeconds"], "autoreply");
        BncAutoreplySettings s;
        s.loaded = readFlag(j, "loaded");
        s.message = readText(j, "message", BNC_MODULE_MAX_TEXT);
        s.cooldownSeconds = readUint(j, "cooldownSeconds", 3600);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(message.length <= BNC_MODULE_MAX_TEXT, "message too long");
        enforce(cooldownSeconds <= 3600, "cooldownSeconds out of range");
    }
}

struct BncAttachRule {
    string channel;
    string search = "*";
    string host = "*!*@*";
    bool exclude;

    void validate() const {
        import std.exception : enforce;
        foreach (part; [channel, search, host]) {
            enforce(part.length && part.length <= BNC_MODULE_MAX_MASK, "Invalid autoattach mask length");
            foreach (c; part) enforce(c > ' ' && c != 127, "Invalid autoattach mask");
        }
    }
}

struct BncAutoattachSettings {
    bool loaded;
    BncAttachRule[] rules;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        auto a = Json.emptyArray;
        foreach (ref rule; rules)
            a ~= Json(["channel": Json(rule.channel), "search": Json(rule.search),
                "host": Json(rule.host), "exclude": Json(rule.exclude)]);
        if (a.length) j["rules"] = a;
        return j;
    }

    static BncAutoattachSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autoattach settings");
        rejectUnknownFields(j, ["loaded", "rules"], "autoattach");
        BncAutoattachSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto a = "rules" in j) {
            enforce(a.type == Json.Type.array && a.length <= BNC_MODULE_MAX_RULES, "Invalid autoattach rules");
            foreach (r; *a) {
                enforce(r.type == Json.Type.object, "Invalid autoattach rule");
                rejectUnknownFields(r, ["channel", "search", "host", "exclude"], "autoattach");
                s.rules ~= BncAttachRule(readText(r, "channel", BNC_MODULE_MAX_MASK),
                    readText(r, "search", BNC_MODULE_MAX_MASK), readText(r, "host", BNC_MODULE_MAX_MASK),
                    readFlag(r, "exclude"));
            }
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(rules.length <= BNC_MODULE_MAX_RULES, "Too many autoattach rules");
        foreach (ref rule; rules) rule.validate();
    }
}

/// Detach on flood, restore only its own detach after the quiet period.
struct BncFlooddetachSettings {
    bool loaded;
    uint quietSeconds = 2;
    uint lines = 5;
    bool silent;

    Json toJson() const {
        return Json(["loaded": Json(loaded), "quietSeconds": Json(cast(long) quietSeconds),
            "lines": Json(cast(long) lines), "silent": Json(silent)]);
    }

    static BncFlooddetachSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid flooddetach settings");
        rejectUnknownFields(j, ["loaded", "quietSeconds", "lines", "silent"], "flooddetach");
        BncFlooddetachSettings s;
        s.loaded = readFlag(j, "loaded");
        if ("quietSeconds" in j) s.quietSeconds = readUint(j, "quietSeconds", 3600);
        if ("lines" in j) s.lines = readUint(j, "lines", 500);
        s.silent = readFlag(j, "silent");
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(quietSeconds && quietSeconds <= 3600 && lines >= 2 && lines <= 500, "Invalid flood limits");
    }
}

/// Channel token validation shared by the channel-rule modules. Literal
/// channels must start with `#` or `&`. Pattern lists (autocycle
/// inclusions/exclusions and voice/op channel scopes) additionally accept
/// `*`/`?` wildcards with a bounded count so one rule cannot force
/// expensive scans. Non-ASCII bytes pass through; ASCII controls, spaces,
/// commas, colons and the nick/host separators `!`/`@` are rejected.
private void enforceChannelPattern(const(char)[] value, string what, bool wildcards) {
    import std.exception : enforce;
    enforce(value.length > 0 && value.length <= BNC_MODULE_MAX_MASK, "Invalid " ~ what);
    enforce(value[0] == '#' || value[0] == '&'
        || (wildcards && (value[0] == '*' || value[0] == '?')), "Invalid " ~ what);
    uint stars;
    foreach (dchar c; value) {
        if (c >= 0x80) continue;
        if (wildcards && (c == '*' || c == '?')) {
            if (c == '*') {
                stars++;
                enforce(stars <= 10, what ~ " pattern too wild");
            }
            continue;
        }
        enforce(c > 0x20 && c != 0x7f && c != ',' && c != ':' && c != '!' && c != '@',
            "Invalid " ~ what);
    }
}

/// Short rule names for `AddUser` entries. Case-insensitive uniqueness
/// within the owning rule list is enforced there.
private void enforceRuleLabel(const(char)[] value, string what) {
    import std.exception : enforce;
    enforce(value.length > 0 && value.length <= BNC_MODULE_MAX_NAME, "Invalid " ~ what);
    foreach (dchar c; value) {
        if (c >= 0x80) continue;
        enforce(c > 0x20 && c != 0x7f && c != ',' && c != ':' && c != '!' && c != '@',
            "Invalid " ~ what);
    }
}

/// Verified IRC services account names for operator grants. Never a
/// password, fingerprint or shared secret: the automation layer matches
/// this against the joiner's verified account and grants nothing while
/// the account is unknown.
private void enforceAccountName(const(char)[] value) {
    import std.exception : enforce;
    enforce(value.length > 0 && value.length <= BNC_MODULE_MAX_MASK, "Invalid account name");
    foreach (dchar c; value) {
        if (c >= 0x80) continue;
        enforce(c > 0x20 && c != 0x7f && c != ',' && c != ':' && c != '!'
            && c != '@' && c != '*' && c != '?', "Invalid account name");
    }
}

/// Hostmask constraints on voice/op rules. `*`/`?` wildcards are allowed
/// with a bounded count; matching is case-insensitive in the automation
/// layer.
private void enforceHostmask(const(char)[] value, string what) {
    import std.exception : enforce;
    enforce(value.length > 0 && value.length <= BNC_MODULE_MAX_MASK, "Invalid " ~ what);
    uint stars;
    foreach (dchar c; value) {
        if (c >= 0x80) continue;
        if (c == '*' || c == '?') {
            if (c == '*') {
                stars++;
                enforce(stars <= 10, what ~ " pattern too wild");
            }
            continue;
        }
        enforce(c > 0x20 && c != 0x7f && c != ',', "Invalid " ~ what);
    }
}

private string[] readChannelList(Json j, string key, bool wildcards) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.array, "Invalid " ~ key);
        enforce(v.length <= BNC_MODULE_MAX_RULES, key ~ " has too many entries");
        string[] rows;
        foreach (entry; *v) {
            enforce(entry.type == Json.Type.string, "Invalid " ~ key ~ " entry");
            enforceChannelPattern(entry.get!string, key ~ " entry", wildcards);
            rows ~= entry.get!string;
        }
        return rows;
    }
    return null;
}

private string[] readHostmaskList(Json j, string key) {
    import std.exception : enforce;
    if (auto v = key in j) {
        enforce(v.type == Json.Type.array, "Invalid " ~ key);
        enforce(v.length <= BNC_MODULE_MAX_MASKS, key ~ " has too many entries");
        string[] rows;
        foreach (entry; *v) {
            enforce(entry.type == Json.Type.string, "Invalid " ~ key ~ " entry");
            enforceHostmask(entry.get!string, key ~ " entry");
            rows ~= entry.get!string;
        }
        return rows;
    }
    return null;
}

/// Sticky channels: the engine rejoins these after kick or forced removal
/// and keeps them joined. Rejoin uses the authoritative managed channel
/// key; no credentials live in these settings and `Stick` never takes one.
struct BncStickychanSettings {
    bool loaded;
    string[] channels;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (channels.length) {
            auto rows = Json.emptyArray;
            foreach (c; channels) rows ~= Json(c);
            j["channels"] = rows;
        }
        return j;
    }

    static BncStickychanSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid stickychan settings");
        rejectUnknownFields(j, ["loaded", "channels"], "stickychan");
        BncStickychanSettings s;
        s.loaded = readFlag(j, "loaded");
        s.channels = readChannelList(j, "channels", false);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(channels.length <= BNC_MODULE_MAX_RULES, "Too many sticky channels");
        bool[string] seen;
        foreach (c; channels) {
            enforceChannelPattern(c, "channels entry", false);
            const folded = c.toLower();
            enforce((folded in seen) is null, "Duplicate sticky channel");
            seen[folded] = true;
        }
    }
}

struct BncKickrejoinSettings {
    bool loaded;
    uint delaySeconds;
    /// Empty means every channel; `except` always wins. Hosted extension:
    /// ZNC rejoins on every kick with no selection.
    string[] channels;
    string[] except;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (delaySeconds) j["delaySeconds"] = Json(cast(long) delaySeconds);
        if (channels.length) {
            auto rows = Json.emptyArray;
            foreach (c; channels) rows ~= Json(c);
            j["channels"] = rows;
        }
        if (except.length) {
            auto rows = Json.emptyArray;
            foreach (c; except) rows ~= Json(c);
            j["except"] = rows;
        }
        return j;
    }

    static BncKickrejoinSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid kickrejoin settings");
        rejectUnknownFields(j, ["loaded", "delaySeconds", "channels", "except"], "kickrejoin");
        BncKickrejoinSettings s;
        s.loaded = readFlag(j, "loaded");
        s.delaySeconds = readUint(j, "delaySeconds", 300);
        s.channels = readChannelList(j, "channels", false);
        s.except = readChannelList(j, "except", false);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(delaySeconds <= 300, "delaySeconds out of range");
        enforce(channels.length <= BNC_MODULE_MAX_RULES, "channels has too many entries");
        enforce(except.length <= BNC_MODULE_MAX_RULES, "except has too many entries");
        foreach (c; channels) enforceChannelPattern(c, "channels entry", false);
        foreach (c; except) enforceChannelPattern(c, "except entry", false);
    }
}

struct BncKeepnickSettings {
    bool loaded;
    /// Set by `Disable`; `Enable` clears it. The engine additionally
    /// suspends in memory on a manual nick change away from the target,
    /// on 435 and on disconnect (mirroring the ZNC timer lifecycle)
    /// without persisting that transient state.
    bool paused;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (paused) j["paused"] = Json(paused);
        return j;
    }

    static BncKeepnickSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid keepnick settings");
        rejectUnknownFields(j, ["loaded", "paused"], "keepnick");
        BncKeepnickSettings s;
        s.loaded = readFlag(j, "loaded");
        s.paused = readFlag(j, "paused");
        return s;
    }

    void validate() const {}
}

struct BncAutocycleSettings {
    bool loaded;
    uint idleSeconds;
    /// ZNC-style selection: inclusions plus `except` exclusions, both
    /// wildcard patterns. Empty `channels` means every channel (the ZNC
    /// default `*`); `except` always wins. `idleSeconds` is a hosted
    /// bound: wait that long of single-occupancy before cycling, 0 keeps
    /// the immediate ZNC behavior.
    string[] channels;
    string[] except;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (idleSeconds) j["idleSeconds"] = Json(cast(long) idleSeconds);
        if (channels.length) {
            auto rows = Json.emptyArray;
            foreach (c; channels) rows ~= Json(c);
            j["channels"] = rows;
        }
        if (except.length) {
            auto rows = Json.emptyArray;
            foreach (c; except) rows ~= Json(c);
            j["except"] = rows;
        }
        return j;
    }

    static BncAutocycleSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autocycle settings");
        rejectUnknownFields(j, ["loaded", "idleSeconds", "channels", "except"], "autocycle");
        BncAutocycleSettings s;
        s.loaded = readFlag(j, "loaded");
        s.idleSeconds = readUint(j, "idleSeconds", 86_400);
        s.channels = readChannelList(j, "channels", true);
        s.except = readChannelList(j, "except", true);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(idleSeconds <= 86_400, "idleSeconds out of range");
        enforce(channels.length <= BNC_MODULE_MAX_RULES, "channels has too many entries");
        enforce(except.length <= BNC_MODULE_MAX_RULES, "except has too many entries");
        foreach (c; channels) enforceChannelPattern(c, "channels entry", true);
        foreach (c; except) enforceChannelPattern(c, "except entry", true);
    }
}

/// One voice grant: matching hostmasks are voiced on the listed channels.
/// An empty channel list means every channel the granter can voice on.
struct BncAutovoiceRule {
    string user;
    string mask;
    string[] channels;

    Json toJson() const {
        auto j = Json(["user": Json(user), "mask": Json(mask)]);
        if (channels.length) {
            auto rows = Json.emptyArray;
            foreach (c; channels) rows ~= Json(c);
            j["channels"] = rows;
        }
        return j;
    }

    static BncAutovoiceRule fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autovoice rule");
        rejectUnknownFields(j, ["user", "mask", "channels"], "autovoice rule");
        BncAutovoiceRule r;
        r.user = readText(j, "user", BNC_MODULE_MAX_NAME);
        r.mask = readText(j, "mask", BNC_MODULE_MAX_MASK);
        r.channels = readChannelList(j, "channels", true);
        r.validate();
        return r;
    }

    void validate() const {
        enforceRuleLabel(user, "user");
        enforceHostmask(mask, "mask");
        foreach (c; channels) enforceChannelPattern(c, "channels entry", true);
    }
}

struct BncAutovoiceSettings {
    bool loaded;
    BncAutovoiceRule[] rules;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (rules.length) {
            auto rows = Json.emptyArray;
            foreach (ref r; rules) rows ~= r.toJson();
            j["rules"] = rows;
        }
        return j;
    }

    static BncAutovoiceSettings fromJson(Json j) {
        import std.conv : to;
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autovoice settings");
        rejectUnknownFields(j, ["loaded", "masks", "rules"], "autovoice");
        BncAutovoiceSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "rules" in j) {
            enforce(("masks" in j) is null, "Ambiguous autovoice settings");
            enforce(v.type == Json.Type.array, "Invalid autovoice rules");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many autovoice rules");
            foreach (row; *v) s.rules ~= BncAutovoiceRule.fromJson(row);
        } else if (auto v = "masks" in j) {
            // Pre-rule blobs carried a bare mask list; adopt each mask as
            // an all-channels rule under a generated name.
            enforce(v.type == Json.Type.array, "Invalid autovoice masks");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many autovoice rules");
            uint n;
            foreach (entry; *v) {
                enforce(entry.type == Json.Type.string, "Invalid autovoice mask");
                enforceHostmask(entry.get!string, "autovoice mask");
                s.rules ~= BncAutovoiceRule("imported" ~ (++n).to!string, entry.get!string, null);
            }
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(rules.length <= BNC_MODULE_MAX_RULES, "Too many autovoice rules");
        bool[string] seen;
        foreach (ref r; rules) {
            r.validate();
            const folded = r.user.toLower();
            enforce((folded in seen) is null, "Duplicate autovoice user");
            seen[folded] = true;
        }
    }
}

/// One operator grant, keyed by verified IRC services account. There is
/// deliberately no password or key field: unlike ZNC's
/// `AddUser <user> <hostmasks> <key> [channels]` plus `!ZNCAO`
/// challenge/response, the engine grants only when the joiner's verified
/// account matches `account` (and any extra hostmask/channel constraints).
/// Empty `masks` means any host; empty `channels` means every channel the
/// granter can op on. The legacy challenge is not answered.
struct BncAutoopRule {
    string account;
    string[] masks;
    string[] channels;

    Json toJson() const {
        auto j = Json(["account": Json(account)]);
        if (masks.length) {
            auto rows = Json.emptyArray;
            foreach (m; masks) rows ~= Json(m);
            j["masks"] = rows;
        }
        if (channels.length) {
            auto rows = Json.emptyArray;
            foreach (c; channels) rows ~= Json(c);
            j["channels"] = rows;
        }
        return j;
    }

    static BncAutoopRule fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autoop rule");
        rejectUnknownFields(j, ["account", "masks", "channels"], "autoop rule");
        BncAutoopRule r;
        r.account = readText(j, "account", BNC_MODULE_MAX_MASK);
        r.masks = readHostmaskList(j, "masks");
        r.channels = readChannelList(j, "channels", true);
        r.validate();
        return r;
    }

    void validate() const {
        import std.exception : enforce;
        enforceAccountName(account);
        enforce(masks.length <= BNC_MODULE_MAX_MASKS, "masks has too many entries");
        enforce(channels.length <= BNC_MODULE_MAX_RULES, "channels has too many entries");
        foreach (m; masks) {
            import std.algorithm : canFind;
            enforceHostmask(m, "masks entry");
            enforce(m.canFind('@'), "Use a hostmask, not a password, with autoop");
        }
        foreach (c; channels) enforceChannelPattern(c, "channels entry", true);
    }
}

/// Operator grants by verified IRC account, with optional extra hostmask
/// and channel constraints. No shared secrets of any kind are stored.
struct BncAutoopSettings {
    bool loaded;
    BncAutoopRule[] rules;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (rules.length) {
            auto rows = Json.emptyArray;
            foreach (ref r; rules) rows ~= r.toJson();
            j["rules"] = rows;
        }
        return j;
    }

    static BncAutoopSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid autoop settings");
        rejectUnknownFields(j, ["loaded", "accounts", "rules"], "autoop");
        BncAutoopSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "rules" in j) {
            enforce(("accounts" in j) is null, "Ambiguous autoop settings");
            enforce(v.type == Json.Type.array, "Invalid autoop rules");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many autoop rules");
            foreach (row; *v) s.rules ~= BncAutoopRule.fromJson(row);
        } else if (auto v = "accounts" in j) {
            // Pre-rule blobs carried bare account names; adopt each as an
            // unconstrained rule for that verified account.
            enforce(v.type == Json.Type.array, "Invalid autoop accounts");
            enforce(v.length <= BNC_MODULE_MAX_RULES, "Too many autoop rules");
            foreach (entry; *v) {
                enforce(entry.type == Json.Type.string, "Invalid autoop account");
                enforceAccountName(entry.get!string);
                s.rules ~= BncAutoopRule(entry.get!string, null, null);
            }
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(rules.length <= BNC_MODULE_MAX_RULES, "Too many autoop rules");
        bool[string] seen;
        foreach (ref r; rules) {
            r.validate();
            const folded = r.account.toLower();
            enforce((folded in seen) is null, "Duplicate autoop account");
            seen[folded] = true;
        }
    }
}

/// Effective instance for one hosted module: a loaded bound network
/// instance first, otherwise the loaded account default. Copies are taken
/// by value (callers pass mutable working copies); returns false when
/// neither is loaded. The engine treats the selected copy as final for
/// that revision.
bool effectiveSetting(T)(T network, T account, bool bound, out T result)
        @safe pure if (__traits(hasMember, T, "loaded")) {
    if (bound && network.loaded) {
        result = network;
        return true;
    }
    if (account.loaded) {
        result = account;
        return true;
    }
    return false;
}

/// Channel-rule match selectors for the owning engine. Matching folds per
/// the network's negotiated CASEMAPPING through the canonical
/// `ircfiber.models.network` routines, so stored rules, bouncer and engine
/// agree what `*!*@*` means. Storage-side dedup stays a plain
/// case-insensitive fold in each struct's `validate()`.
bool stickyChannelKept(const BncStickychanSettings s, string channel, IrcCaseMapping mapping)
        @safe pure nothrow {
    import ircfiber.models.network : ircCaseEquals;
    foreach (e; s.channels)
        if (ircCaseEquals(e, channel, mapping)) return true;
    return false;
}

bool kickRejoinApplies(const BncKickrejoinSettings s, string channel, IrcCaseMapping mapping)
        @safe pure nothrow {
    import ircfiber.models.network : ircCaseEquals;
    foreach (e; s.except)
        if (ircCaseEquals(e, channel, mapping)) return false;
    if (!s.channels.length) return true;
    foreach (c; s.channels)
        if (ircCaseEquals(c, channel, mapping)) return true;
    return false;
}

bool keepnickResumed(BncKeepnickSettings s) @safe pure nothrow @nogc {
    return !s.paused;
}

bool autocycleApplies(const BncAutocycleSettings s, string channel, IrcCaseMapping mapping)
        @safe pure nothrow {
    import ircfiber.models.network : ircMaskMatch;
    foreach (e; s.except)
        if (ircMaskMatch(e, channel, mapping)) return false;
    if (!s.channels.length) return true;
    foreach (c; s.channels)
        if (ircMaskMatch(c, channel, mapping)) return true;
    return false;
}

/// Index of the first voice rule matching hostmask and channel, or -1.
/// Empty rule channels mean every channel.
int findAutovoiceRule(BncAutovoiceSettings s, string hostmask, string channel,
        IrcCaseMapping mapping) @safe pure nothrow {
    import ircfiber.models.network : ircMaskMatch;
    foreach (i, ref r; s.rules) {
        if (!ircMaskMatch(r.mask, hostmask, mapping)) continue;
        if (r.channels.length) {
            bool hit;
            foreach (c; r.channels)
                if (ircMaskMatch(c, channel, mapping)) {
                    hit = true;
                    break;
                }
            if (!hit) continue;
        }
        return cast(int) i;
    }
    return -1;
}

/// Index of the first op rule matching a verified account plus optional
/// hostmask/channel constraints, or -1. An unknown (empty) account never
/// matches: fail closed, never fall back to hostmask alone.
int findAutoopRule(BncAutoopSettings s, string account, string hostmask, string channel,
        IrcCaseMapping mapping) @safe pure nothrow {
    import ircfiber.models.network : ircCaseEquals, ircMaskMatch;
    if (!account.length) return -1;
    foreach (i, ref r; s.rules) {
        if (!ircCaseEquals(r.account, account, mapping)) continue;
        if (r.masks.length) {
            bool hit;
            foreach (m; r.masks)
                if (ircMaskMatch(m, hostmask, mapping)) {
                    hit = true;
                    break;
                }
            if (!hit) continue;
        }
        if (r.channels.length) {
            bool hit;
            foreach (c; r.channels)
                if (ircMaskMatch(c, channel, mapping)) {
                    hit = true;
                    break;
                }
            if (!hit) continue;
        }
        return cast(int) i;
    }
    return -1;
}

struct BncBlockMotdSettings {
    bool loaded;

    Json toJson() const { return Json(["loaded": Json(loaded)]); }

    static BncBlockMotdSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid block_motd settings");
        rejectUnknownFields(j, ["loaded"], "block_motd");
        BncBlockMotdSettings s;
        s.loaded = readFlag(j, "loaded");
        return s;
    }

    void validate() const {}
}

struct BncMissingmotdSettings {
    bool loaded;
    string message;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (message.length) j["message"] = Json(message);
        return j;
    }

    static BncMissingmotdSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid missingmotd settings");
        rejectUnknownFields(j, ["loaded", "message"], "missingmotd");
        BncMissingmotdSettings s;
        s.loaded = readFlag(j, "loaded");
        s.message = readText(j, "message", BNC_MODULE_MAX_TEXT);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(message.length <= BNC_MODULE_MAX_TEXT, "message too long");
    }
}

struct BncModulesOnlineSettings {
    bool loaded;

    Json toJson() const { return Json(["loaded": Json(loaded)]); }

    static BncModulesOnlineSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid modules_online settings");
        rejectUnknownFields(j, ["loaded"], "modules_online");
        BncModulesOnlineSettings s;
        s.loaded = readFlag(j, "loaded");
        return s;
    }

    void validate() const {}
}

struct BncDisconkickSettings {
    bool loaded;
    string message;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (message.length) j["message"] = Json(message);
        return j;
    }

    static BncDisconkickSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid disconkick settings");
        rejectUnknownFields(j, ["loaded", "message"], "disconkick");
        BncDisconkickSettings s;
        s.loaded = readFlag(j, "loaded");
        s.message = readText(j, "message", BNC_MODULE_MAX_TEXT);
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(message.length <= BNC_MODULE_MAX_TEXT, "message too long");
    }
}

/// Strip control codes from delivered copies only; the archive is untouched.
struct BncStripcontrolsSettings {
    bool loaded;
    bool messages = true;
    bool notices = true;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (messages != BncStripcontrolsSettings.init.messages) j["messages"] = Json(messages);
        if (notices != BncStripcontrolsSettings.init.notices) j["notices"] = Json(notices);
        return j;
    }

    static BncStripcontrolsSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid stripcontrols settings");
        rejectUnknownFields(j, ["loaded", "messages", "notices"], "stripcontrols");
        BncStripcontrolsSettings s;
        s.loaded = readFlag(j, "loaded");
        s.messages = readFlagDefault(j, "messages", true);
        s.notices = readFlagDefault(j, "notices", true);
        return s;
    }

    void validate() const {}
}

struct BncCtcpfloodSettings {
    bool loaded;
    uint maxQueries = 5;
    uint windowSeconds = 60;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (maxQueries != BncCtcpfloodSettings.init.maxQueries)
            j["maxQueries"] = Json(cast(long) maxQueries);
        if (windowSeconds != BncCtcpfloodSettings.init.windowSeconds)
            j["windowSeconds"] = Json(cast(long) windowSeconds);
        return j;
    }

    static BncCtcpfloodSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid ctcpflood settings");
        rejectUnknownFields(j, ["loaded", "maxQueries", "windowSeconds"], "ctcpflood");
        BncCtcpfloodSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "maxQueries" in j) {
            enforce(v.type == Json.Type.int_, "Invalid maxQueries");
            const n = v.get!long;
            enforce(n >= 0 && n <= 50, "maxQueries out of range");
            s.maxQueries = cast(uint) n;
        }
        if (auto v = "windowSeconds" in j) {
            enforce(v.type == Json.Type.int_, "Invalid windowSeconds");
            const n = v.get!long;
            enforce(n >= 0 && n <= 300, "windowSeconds out of range");
            s.windowSeconds = cast(uint) n;
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        enforce(maxQueries <= 50, "maxQueries out of range");
        enforce(windowSeconds <= 300, "windowSeconds out of range");
    }
}

struct BncClearbufferonmsgSettings {
    bool loaded;
    bool onPrivmsg = true;
    bool onNotice;
    bool onCtcp;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (onPrivmsg != BncClearbufferonmsgSettings.init.onPrivmsg) j["onPrivmsg"] = Json(onPrivmsg);
        if (onNotice) j["onNotice"] = Json(onNotice);
        if (onCtcp) j["onCtcp"] = Json(onCtcp);
        return j;
    }

    static BncClearbufferonmsgSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid clearbufferonmsg settings");
        rejectUnknownFields(j, ["loaded", "onPrivmsg", "onNotice", "onCtcp"], "clearbufferonmsg");
        BncClearbufferonmsgSettings s;
        s.loaded = readFlag(j, "loaded");
        s.onPrivmsg = readFlagDefault(j, "onPrivmsg", true);
        s.onNotice = readFlag(j, "onNotice");
        s.onCtcp = readFlag(j, "onCtcp");
        return s;
    }

    void validate() const {}
}

/// Per-device channel filtering: which identified clients opt in. The
/// actual hidden-channel targets live in the per-client session store
/// (`B/device_views.d`), never here.
struct BncChanfilterSettings {
    bool loaded;
    string[] clients;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (clients.length) {
            auto rows = Json.emptyArray;
            foreach (c; clients) rows ~= Json(c);
            j["clients"] = rows;
        }
        return j;
    }

    static BncChanfilterSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid chanfilter settings");
        rejectUnknownFields(j, ["loaded", "clients"], "chanfilter");
        BncChanfilterSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "clients" in j) {
            enforce(v.type == Json.Type.array, "Invalid chanfilter clients");
            enforce(v.length <= BNC_DEVICE_MAX_CLIENTS, "Too many chanfilter clients");
            foreach (entry; *v) {
                enforce(entry.type == Json.Type.string, "Invalid chanfilter client");
                enforceDeviceClientId(entry.get!string);
                s.clients ~= entry.get!string;
            }
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(clients.length <= BNC_DEVICE_MAX_CLIENTS, "Too many chanfilter clients");
        bool[string] seen;
        foreach (c; clients) {
            enforceDeviceClientId(c);
            const folded = c.toLower();
            enforce((folded in seen) is null, "Duplicate chanfilter client");
            seen[folded] = true;
        }
    }
}

/// One clientbuffer override. `lines`/`timeLimit` of `-1` inherit the
/// module defaults; `excluded` opts the client back out while keeping its
/// record. Membership alone never stores hidden targets or cutoffs.
struct BncClientbufferEntry {
    string id;
    int lines = -1;
    int timeLimit = -1;
    bool excluded;

    Json toJson() const {
        auto j = Json(["id": Json(id)]);
        if (lines != -1) j["lines"] = Json(cast(long) lines);
        if (timeLimit != -1) j["timeLimit"] = Json(cast(long) timeLimit);
        if (excluded) j["excluded"] = Json(excluded);
        return j;
    }

    static BncClientbufferEntry fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid clientbuffer entry");
        rejectUnknownFields(j, ["id", "lines", "timeLimit", "excluded"], "clientbuffer entry");
        BncClientbufferEntry e;
        if (auto v = "id" in j) {
            enforce(v.type == Json.Type.string, "Invalid clientbuffer id");
            e.id = v.get!string;
        }
        enforceDeviceClientId(e.id);
        if (auto v = "lines" in j) {
            enforce(v.type == Json.Type.int_, "Invalid clientbuffer lines");
            const n = v.get!long;
            enforce(n >= -1 && n <= BNC_DEVICE_LINES_MAX, "clientbuffer lines out of range");
            e.lines = cast(int) n;
        }
        if (auto v = "timeLimit" in j) {
            enforce(v.type == Json.Type.int_, "Invalid clientbuffer timeLimit");
            const n = v.get!long;
            enforce(n >= -1 && n <= BNC_DEVICE_TIMELIMIT_MAX, "clientbuffer timeLimit out of range");
            e.timeLimit = cast(int) n;
        }
        if (auto v = "excluded" in j) {
            enforce(v.type == Json.Type.bool_, "Invalid clientbuffer excluded");
            e.excluded = v.get!bool;
        }
        e.validate();
        return e;
    }

    void validate() const {
        import std.exception : enforce;
        enforceDeviceClientId(id);
        enforce(lines >= -1 && lines <= BNC_DEVICE_LINES_MAX, "clientbuffer lines out of range");
        enforce(timeLimit >= -1 && timeLimit <= BNC_DEVICE_TIMELIMIT_MAX,
            "clientbuffer timeLimit out of range");
    }
}

/// Per-device client buffers for identified clients. Hidden targets and
/// replay cutoffs live in the per-client session store, never here.
/// `defaultLines`/`defaultTimeLimit` of `-1` inherit the account buffer
/// default; `autoAdd` registers unknown identified clients on connect.
struct BncClientbufferSettings {
    bool loaded;
    int defaultLines = -1;
    bool autoAdd;
    int defaultTimeLimit = -1;
    BncClientbufferEntry[] devices;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (defaultLines != BncClientbufferSettings.init.defaultLines)
            j["defaultLines"] = Json(cast(long) defaultLines);
        if (autoAdd) j["autoAdd"] = Json(autoAdd);
        if (defaultTimeLimit != BncClientbufferSettings.init.defaultTimeLimit)
            j["defaultTimeLimit"] = Json(cast(long) defaultTimeLimit);
        if (devices.length) {
            auto rows = Json.emptyArray;
            foreach (ref e; devices) rows ~= e.toJson();
            j["devices"] = rows;
        }
        return j;
    }

    static BncClientbufferSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid clientbuffer settings");
        rejectUnknownFields(j, ["loaded", "defaultLines", "autoAdd", "defaultTimeLimit", "devices"],
            "clientbuffer");
        BncClientbufferSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "defaultLines" in j) {
            enforce(v.type == Json.Type.int_, "Invalid defaultLines");
            const n = v.get!long;
            enforce(n >= -1 && n <= BNC_DEVICE_LINES_MAX, "defaultLines out of range");
            s.defaultLines = cast(int) n;
        }
        s.autoAdd = readFlag(j, "autoAdd");
        if (auto v = "defaultTimeLimit" in j) {
            enforce(v.type == Json.Type.int_, "Invalid defaultTimeLimit");
            const n = v.get!long;
            enforce(n >= -1 && n <= BNC_DEVICE_TIMELIMIT_MAX, "defaultTimeLimit out of range");
            s.defaultTimeLimit = cast(int) n;
        }
        if (auto v = "devices" in j) {
            enforce(v.type == Json.Type.array, "Invalid clientbuffer devices");
            enforce(v.length <= BNC_DEVICE_MAX_CLIENTS, "Too many clientbuffer clients");
            foreach (row; *v) s.devices ~= BncClientbufferEntry.fromJson(row);
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(defaultLines >= -1 && defaultLines <= BNC_DEVICE_LINES_MAX,
            "defaultLines out of range");
        enforce(defaultTimeLimit >= -1 && defaultTimeLimit <= BNC_DEVICE_TIMELIMIT_MAX,
            "defaultTimeLimit out of range");
        enforce(devices.length <= BNC_DEVICE_MAX_CLIENTS, "Too many clientbuffer clients");
        bool[string] seen;
        foreach (ref e; devices) {
            e.validate();
            const folded = e.id.toLower();
            enforce((folded in seen) is null, "Duplicate clientbuffer client");
            seen[folded] = true;
        }
    }
}

/// One playback per-client line limit. Only positive limits are stored;
/// `LIMIT <client> <=0` clears the entry and inherits the account default.
struct BncPlaybackEntry {
    string id;
    int limit;

    Json toJson() const { return Json(["id": Json(id), "limit": Json(cast(long) limit)]); }

    static BncPlaybackEntry fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid playback entry");
        rejectUnknownFields(j, ["id", "limit"], "playback entry");
        BncPlaybackEntry e;
        if (auto v = "id" in j) {
            enforce(v.type == Json.Type.string, "Invalid playback id");
            e.id = v.get!string;
        }
        enforceDeviceClientId(e.id);
        if (auto v = "limit" in j) {
            enforce(v.type == Json.Type.int_, "Invalid playback limit");
            const n = v.get!long;
            enforce(n >= 1 && n <= BNC_DEVICE_LINES_MAX, "playback limit out of range");
            e.limit = cast(int) n;
        } else {
            throw new Exception("Invalid playback limit");
        }
        e.validate();
        return e;
    }

    void validate() const {
        import std.exception : enforce;
        enforceDeviceClientId(id);
        enforce(limit >= 1 && limit <= BNC_DEVICE_LINES_MAX, "playback limit out of range");
    }
}

/// Per-client playback limits for identified clients. Buffer selection and
/// ranges (`PLAY`/`LIST`/`CLEAR`) read the archive through the session
/// layer and are never persisted here. When loaded, anonymous clients
/// inherit the account default.
struct BncPlaybackSettings {
    bool loaded;
    BncPlaybackEntry[] devices;

    Json toJson() const {
        auto j = Json(["loaded": Json(loaded)]);
        if (devices.length) {
            auto rows = Json.emptyArray;
            foreach (ref e; devices) rows ~= e.toJson();
            j["devices"] = rows;
        }
        return j;
    }

    static BncPlaybackSettings fromJson(Json j) {
        import std.exception : enforce;
        enforce(j.type == Json.Type.object, "Invalid playback settings");
        rejectUnknownFields(j, ["loaded", "devices"], "playback");
        BncPlaybackSettings s;
        s.loaded = readFlag(j, "loaded");
        if (auto v = "devices" in j) {
            enforce(v.type == Json.Type.array, "Invalid playback devices");
            enforce(v.length <= BNC_DEVICE_MAX_CLIENTS, "Too many playback clients");
            foreach (row; *v) s.devices ~= BncPlaybackEntry.fromJson(row);
        }
        s.validate();
        return s;
    }

    void validate() const {
        import std.exception : enforce;
        import std.uni : toLower;
        enforce(devices.length <= BNC_DEVICE_MAX_CLIENTS, "Too many playback clients");
        bool[string] seen;
        foreach (ref e; devices) {
            e.validate();
            const folded = e.id.toLower();
            enforce((folded in seen) is null, "Duplicate playback client");
            seen[folded] = true;
        }
    }
}

/// The per-scope hosted-module record. See the module doc for the contract.
struct BncModuleSettings {
    /// Monotonic writer revision for conflict reporting; saturates.
    uint revision;
    BncNotesSettings notes;
    BncAliasSettings aliasModule;
    BncWatchSettings watch;
    BncClientNotifySettings clientnotify;
    BncSimpleAwaySettings simpleAway;
    BncAutoreplySettings autoreply;
    BncAwaystoreSettings awaystore;
    BncAutoattachSettings autoattach;
    BncFlooddetachSettings flooddetach;
    BncStickychanSettings stickychan;
    BncKickrejoinSettings kickrejoin;
    BncKeepnickSettings keepnick;
    BncAutocycleSettings autocycle;
    BncAutovoiceSettings autovoice;
    BncAutoopSettings autoop;
    BncBlockMotdSettings blockMotd;
    BncMissingmotdSettings missingmotd;
    BncModulesOnlineSettings modulesOnline;
    BncDisconkickSettings disconkick;
    BncStripcontrolsSettings stripcontrols;
    BncCtcpfloodSettings ctcpflood;
    BncClearbufferonmsgSettings clearbufferonmsg;
    BncChanfilterSettings chanfilter;
    BncClientbufferSettings clientbuffer;
    BncPlaybackSettings playback;

    /// Whether `name` is a known hosted module.
    static bool isKnownModule(string name) @safe pure {
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) return true;
        }
        return false;
    }

    /// The load flag for `name`; unknown names read `false`, never throw.
    bool enabled(string name) const @safe pure nothrow @nogc {
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) return __traits(getMember, this, entry[1]).loaded;
        }
        return false;
    }

    /// Sets the load flag for `name`. Unknown names return `false` and
    /// change nothing; per-module arguments are edited on the typed
    /// members and checked by `validate()`.
    bool setEnabled(string name, bool value) @safe pure {
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) {
                __traits(getMember, this, entry[1]).loaded = value;
                return true;
            }
        }
        return false;
    }

    /// Isolate exactly one typed member for the private setup store. Never
    /// serialize the other modules (or let a saved profile replace them).
    Json profile(string name) const {
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) return __traits(getMember, this, entry[1]).toJson();
        }
        throw new Exception("Unknown module profile");
    }

    /// Stable field order for the private base revision, independent of
    /// JSON object iteration and of changes to unrelated modules.
    string profileIdentity(string name) const {
        import std.conv : to;
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) return __traits(getMember, this, entry[1]).to!string;
        }
        throw new Exception("Unknown module profile");
    }

    void useProfile(string name, Json profile) {
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (name == entry[0]) {
                __traits(getMember, this, entry[1]) = typeof(__traits(getMember, this, entry[1])).fromJson(profile);
                return;
            }
        }
        throw new Exception("Unknown module profile");
    }

    /// Enabled names in `BNC_MODULE_NAMES` order.
    string[] loadedModuleNames() const @safe pure {
        string[] names;
        static foreach (entry; BNC_MODULE_MEMBERS) {
            if (__traits(getMember, this, entry[1]).loaded) names ~= entry[0];
        }
        return names;
    }

    /// Saturating revision bump for field-scoped compare-and-set.
    void bumpRevision() @safe pure nothrow {
        if (revision < uint.max) revision++;
    }

    /// Re-checks every bound; throws on the first violation.
    void validate() const {
        static foreach (entry; BNC_MODULE_MEMBERS)
            __traits(getMember, this, entry[1]).validate();
    }

    /// Only non-default modules are emitted, so untouched records stay a
    /// bare `{"revision":N}` and legacy decoders see nothing new.
    Json toJson() const {
        auto j = Json.emptyObject;
        j["revision"] = Json(cast(long) revision);
        static foreach (entry; BNC_MODULE_MEMBERS) {
            {
                auto current = __traits(getMember, this, entry[1]);
                if (current != typeof(current).init) j[entry[0]] = current.toJson();
            }
        }
        return j;
    }

    static BncModuleSettings fromJson(Json j) {
        import std.exception : enforce;
        if (j.type == Json.Type.undefined) return BncModuleSettings.init;
        enforce(j.type == Json.Type.object, "Invalid BNC module settings");
        BncModuleSettings s;
        if (auto r = "revision" in j) {
            enforce(r.type == Json.Type.int_, "Invalid BNC module revision");
            const n = r.get!long;
            enforce(n >= 0 && n <= uint.max, "Invalid BNC module revision");
            s.revision = cast(uint) n;
        }
        foreach (string key, val; j) {
            if (key == "revision") continue;
            bool known = false;
            static foreach (entry; BNC_MODULE_MEMBERS) {
                if (!known && key == entry[0]) {
                    __traits(getMember, s, entry[1])
                        = typeof(__traits(getMember, s, entry[1])).fromJson(val);
                    known = true;
                }
            }
            enforce(known, "Unknown BNC module: " ~ key);
        }
        s.validate();
        return s;
    }
}

@("BncModuleSettings defaults enable nothing and omit defaults on the wire")
unittest {
    const init = BncModuleSettings.init;
    assert(init.revision == 0);
    foreach (name; BNC_MODULE_NAMES) assert(!init.enabled(name));
    assert(!init.enabled("controlpanel"));
    assert(!init.enabled("perform"));
    assert(!init.enabled("bogus"));
    assert(!BncModuleSettings.isKnownModule("bogus"));
    assert(BncModuleSettings.isKnownModule("alias"));
    assert(BncModuleSettings.isKnownModule("awaystore"));
    const wire = init.toJson();
    assert(wire["revision"].get!long == 0);
    assert(wire.length == 1, "untouched records stay a bare revision");
    assert(BncModuleSettings.fromJson(wire) == init);
    assert(BncModuleSettings.fromJson(Json.undefined) == init);
}

@("BncModuleSettings load flags round-trip and list in closed order")
unittest {
    BncModuleSettings s;
    assert(s.setEnabled("alias", true));
    assert(s.setEnabled("ctcpflood", true));
    assert(s.setEnabled("clientbuffer", true));
    assert(!s.setEnabled("bogus", true));
    assert(!s.setEnabled("perform", true), "legacy built-ins stay out of this set");
    assert(s.enabled("alias") && s.enabled("ctcpflood") && s.enabled("clientbuffer"));
    assert(s.loadedModuleNames() == ["alias", "ctcpflood", "clientbuffer"]);
    s.bumpRevision();
    const back = BncModuleSettings.fromJson(s.toJson());
    assert(back == s);
    assert(back.loadedModuleNames() == ["alias", "ctcpflood", "clientbuffer"]);
    assert(back.ctcpflood.maxQueries == 5 && back.ctcpflood.windowSeconds == 60);
    assert(back.clientbuffer.defaultLines == -1);
}

@("BncModuleSettings per-module args round-trip")
unittest {
    BncModuleSettings s;
    s.aliasModule.loaded = true;
    s.aliasModule.rules = [BncAliasRule("ll", "/me laughs"), BncAliasRule("w", "PRIVMSG $0 :$1-")];
    s.watch.loaded = true;
    s.watch.rules = [BncWatchRule("*deploy*", "ci-bot")];
    s.simpleAway.loaded = true;
    s.simpleAway.reason = "afk";
    s.simpleAway.idleMinutes = 30;
    s.simpleAway.delaySeconds = 90;
    s.simpleAway.minClients = 2;
    s.autoreply.loaded = true;
    s.autoreply.message = "away";
    s.autoreply.cooldownSeconds = 300;
    s.kickrejoin.delaySeconds = 10;
    s.flooddetach.quietSeconds = 120;
    s.autocycle.idleSeconds = 3600;
    s.autovoice.rules = [BncAutovoiceRule("helper", "*!*@trusted.example", ["#ops"])];
    s.autoop.rules = [BncAutoopRule("admin", null, ["#ops"])];
    s.missingmotd.message = "welcome back";
    s.disconkick.message = "client gone";
    s.stripcontrols.notices = false;
    s.ctcpflood.maxQueries = 10;
    s.clearbufferonmsg.onNotice = true;
    s.validate();
    const back = BncModuleSettings.fromJson(s.toJson());
    assert(back == s);
    assert(back.enabled("alias") && back.aliasModule.rules.length == 2);
    assert(back.watch.rules[0] == BncWatchRule("*deploy*", "ci-bot"));
    assert(back.stripcontrols.messages && !back.stripcontrols.notices);
    assert(back.clearbufferonmsg.onPrivmsg && back.clearbufferonmsg.onNotice && !back.clearbufferonmsg.onCtcp);
}

@("BncModuleSettings rejects malformed types, unknown names and unbounded data")
unittest {
    import std.exception : assertThrown;
    import vibe.data.json : parseJsonString;

    // Wrong top-level type.
    assertThrown!Exception(BncModuleSettings.fromJson(parseJsonString(`[]`)));
    // Unknown module.
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"shell":{"loaded":true}}`)));
    // Unknown field inside a module.
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"alias":{"loaded":true,"bogus":1}}`)));
    // Wrong flag type.
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"alias":{"loaded":"yes"}}`)));
    // Null module value.
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"alias":null}`)));
    // Bad revision.
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"revision":-1}`)));
    assertThrown!Exception(
        BncModuleSettings.fromJson(parseJsonString(`{"revision":"3"}`)));
    // Overlong text.
    string big;
    foreach (i; 0 .. BNC_MODULE_MAX_TEXT + 1) big ~= "x";
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"missingmotd":{"loaded":true,"message":"` ~ big ~ `"}}`)));
    // Empty alias rule and too many rules.
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"alias":{"loaded":true,"rules":[{"name":"","expansion":"x"}]}}`)));
    auto many = `{"alias":{"loaded":true,"rules":[`;
    foreach (i; 0 .. BNC_MODULE_MAX_RULES + 1) {
        if (i) many ~= ",";
        many ~= `{"name":"a` ~ cast(char)('0' + i % 10) ~ `","expansion":"x"}`;
    }
    assertThrown!Exception(BncModuleSettings.fromJson(parseJsonString(many ~ `]}`)));
    // Out-of-range numbers.
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"kickrejoin":{"loaded":true,"delaySeconds":301}}`)));
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"simple_away":{"loaded":true,"delaySeconds":86401}}`)));
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"simple_away":{"loaded":true,"minClients":17}}`)));
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"clientbuffer":{"loaded":true,"defaultLines":-2}}`)));
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"clientbuffer":{"loaded":true,"defaultLines":1001}}`)));
    assertThrown!Exception(BncModuleSettings.fromJson(
        parseJsonString(`{"ctcpflood":{"loaded":true,"maxQueries":51}}`)));
    // Programmatic violations fail too.
    BncModuleSettings bad;
    bad.autovoice.rules = new BncAutovoiceRule[BNC_MODULE_MAX_RULES + 1];
    assertThrown!Exception(bad.validate());
}

@("BncModuleSettings revision saturates instead of wrapping")
unittest {
    BncModuleSettings s;
    s.bumpRevision();
    assert(s.revision == 1);
    s.revision = uint.max;
    s.bumpRevision();
    assert(s.revision == uint.max);
    const back = BncModuleSettings.fromJson(s.toJson());
    assert(back.revision == uint.max);
}
