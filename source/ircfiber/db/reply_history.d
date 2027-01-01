module ircfiber.db.reply_history;

import std.algorithm : canFind, min, sort;
import std.conv : to;
import std.exception : enforce;
import ircfiber.db.history_visibility : HistoryReadScope;
import ircfiber.db.history_suppression : HistorySuppressionRepository;
import ircfiber.db.message_search : SearchRow;
import ircfiber.db.mongo : AppMongoConnection;
import vibe.db.mongo.cursor : FindOptions;
import vibe.db.mongo.mongo : MongoDatabase;
import std.string : startsWith;
import vibe.data.bson : Bson, serializeToBson;
import vibe.data.json : Json, parseJsonString;

bool validReplyId(string id) @safe {
    if (!id.length || id.length > 512) return false;
    foreach (char c; id) if (c < 32 || c == 127) return false;
    return true;
}

private string field(const Json row, string key) @trusted {
    if (row.type != Json.Type.object) return null;
    auto value = row[key];
    return value.type == Json.Type.string ? value.get!string : null;
}

private struct Edge {
    string id, parent, target, nick, hostmask, label, command, text, chunk;
    int part, total;
    bool edit, redact;

    string[] keys() const @safe {
        string[] result;
        if (id.length) result ~= "m:" ~ id;
        if (parent.length) result ~= "p:" ~ parent;
        if (target.length) result ~= "u:" ~ target;
        if (chunk.length) result ~= chunk;
        return result;
    }
}

// Only parse the public wire header. A non-chunk encrypted body remains opaque.
private void parseChunk(ref Edge edge) @safe {
    const text = edge.text;
    if (text.length < 15 || !(text.startsWith("!MLS1:") || text.startsWith("!PGP1:"))) return;
    foreach (char c; text[6 .. 10]) if (!canFind("0123456789abcdef", c)) return;
    if (text[10] != ':') return;
    size_t pos = 11;
    int number(char separator) {
        int n;
        const start = pos;
        while (pos < text.length && pos - start < 2 && text[pos] >= '0' && text[pos] <= '9')
            n = n * 10 + text[pos++] - '0';
        return pos < text.length && text[pos++] == separator ? n : 0;
    }
    const part = number('/');
    const total = number(':');
    if (!part || part > total || text[pos .. $].canFind('\n') || text[pos .. $].canFind('\r')) return;
    edge.part = part;
    edge.total = total;
    edge.chunk = "c:" ~ text[0 .. 10];
}

private Edge classify(const Json row) @trusted {
    if (row.type != Json.Type.object) return Edge.init;
    const tags = row["tags"];
    if (tags.type != Json.Type.undefined && tags.type != Json.Type.object) return Edge.init;
    bool malformed;
    string pick(string full, string compact, string tag = "", string fallbackTag = "") {
        foreach (i, name; [full, compact, tag, fallbackTag]) {
            if (!name.length || (i >= 2 && tags.type != Json.Type.object)) continue;
            const value = i < 2 ? row[name] : tags[name];
            if (value.type == Json.Type.undefined) continue;
            if (value.type != Json.Type.string) { malformed = true; return null; }
            auto s = value.get!string;
            if (s.length) return s;
        }
        return null;
    }
    Edge e;
    e.command = pick("command", "c");
    if (malformed) return Edge.init;
    if (e.command == "REDACT") {
        const params = row["params"].type == Json.Type.undefined ? row["p"] : row["params"];
        if (params.type != Json.Type.array || params.length < 2 || params[1].type != Json.Type.string) return Edge.init;
        e.target = params[1].get!string;
        e.redact = true;
        return validReplyId(e.target) ? e : Edge.init;
    }
    const parent = pick("replyTo", "rp", "+reply", "+draft/reply");
    // An invalid reference cannot invalidate an independent chat identity.
    malformed = false;
    e.nick = pick("nick", "n");
    if (malformed || !e.nick.length) return Edge.init;
    if (e.command == "TAGMSG") {
        const add = pick("rx", "", "+react", "+draft/react");
        const remove = pick("ux", "", "+unreact", "+draft/unreact");
        if (malformed || (!add.length && !remove.length) || !validReplyId(parent)) return Edge.init;
        e.target = parent;
        return e;
    }
    if (e.command != "PRIVMSG" && e.command != "NOTICE") return Edge.init;
    e.text = pick("text", "x");
    e.hostmask = pick("hostmask", "hm");
    e.label = pick("label", "l");
    if (!e.label.length) e.label = field(row, "le");
    if (!validReplyId(e.label)) e.label = null;
    e.target = pick("editOf", "eo", "edit_of");
    if (malformed) return Edge.init;
    parseChunk(e);
    if (e.target.length) {
        e.edit = true;
        return validReplyId(e.target) ? e : Edge.init;
    }
    if (!e.text.length || pick("ct", "ctcp", "ctcp").length || field(row, "phase").length || field(tags, "phase").length)
        return Edge.init;
    if (e.text.canFind('\x01') && !(e.command == "PRIVMSG" && e.text.length >= 9 &&
            e.text.startsWith("\x01ACTION ") && e.text[$-1] == '\x01' && !e.text[8 .. $-1].canFind('\x01')))
        return Edge.init;
    e.id = pick("msgid", "m", "msgid");
    if (!e.id.length) e.id = field(row, "i");
    if (malformed || !validReplyId(e.id)) return Edge.init;
    if (validReplyId(parent) && parent != e.id) e.parent = parent;
    return e;
}

void addReplyMetadata(ref Bson doc, Json event) @trusted {
    doc["replyVersion"] = Bson(1);
    auto keys = classify(event).keys();
    if (keys.length) doc["replyKeys"] = serializeToBson(keys);
}

final class ReplyHistoryNotReady : Exception {
    this() { super("Reply history is not ready"); }
}

private long integer(Bson value) {
    if (value.type == Bson.Type.int_) return value.get!int;
    if (value.type == Bson.Type.long_) return value.get!long;
    return 0;
}

private long number(Json event, string key) {
    return event[key].type == Json.Type.int_ ? event[key].get!long : 0;
}

private struct Source {
    string key, server;
    long t, eid;
    Edge edge;
    Json event;
    bool hot;

    bool before(ref const Source other) const {
        if (t != other.t) return t < other.t;
        if (eid != other.eid) return eid < other.eid;
        return key < other.key;
    }
}

private struct Logical {
    Source[] parts;
    Source last;
    string parent, label;
    bool redacted;
    Source[] edit, reactions;
}

/// Per-request index. The hot list never gets re-read for controls or siblings.
private final class Reader {
    MongoDatabase db;
    HistoryReadScope view;
    string channel;
    Source[][string] tail;
    enum pageSize = 200;

    this(ref HistoryReadScope view, string channel, Json[] hot) {
        this.view = view;
        this.channel = channel;
        db = AppMongoConnection.getDb();
        bool lookup, coverage;
        foreach (index; db["messages"].listIndexes!Bson()) {
            const name = index["name"].get!string;
            if (name == "reply_lookup_v1") lookup = true;
            if (name == "reply_coverage_v1") coverage = true;
        }
        if (!lookup || !coverage) throw new ReplyHistoryNotReady;
        FindOptions options;
        options.limit = 1;
        options.hint = Bson("reply_coverage_v1");
        options.projection = Bson(["_id": Bson(1)]);
        options.maxTimeMS = 2000;
        auto uncovered = Bson(["channel": Bson(channel), "replyVersion": Bson(["$ne": Bson(1)])]);
        foreach (doc; db["messages"].find(view.filter(uncovered), options))
            throw new ReplyHistoryNotReady;
        foreach (i, event; hot) {
            auto edge = classify(event);
            auto server = field(event, "_replyServer");
            if (!server.length) server = "legacy";
            const t = number(event, "t");
            const eid = number(event, "eid");
            auto source = Source("hot:" ~ i.to!string, server, t ? t : number(event, "timestamp"), eid, edge, event, true);
            foreach (key; edge.keys()) tail[key] ~= source;
        }
    }

    private Source decode(Bson doc) {
        auto event = parseJsonString(doc["payload"].get!string);
        auto t = integer(doc["t"]), eid = integer(doc["eid"]);
        enforce(event.type == Json.Type.object && t > 0 && number(event, "t") == t, "Invalid reply evidence");
        foreach (key; ["nid", "networkId", "historyOwnerId"]) {
            auto value = event[key];
            if (value.type != Json.Type.undefined)
                enforce(value.type == Json.Type.string && value.get!string ==
                    (key == "historyOwnerId" ? view.ownerId : view.networkId), "Invalid reply scope");
        }
        auto edge = classify(event);
        if (edge.id.length && doc["msgid"].type == Bson.Type.string && doc["msgid"].get!string.length)
            enforce(edge.id == doc["msgid"].get!string, "Conflicting reply identity");
        return Source(doc["_id"].get!string, doc["serverId"].get!string, t, eid, edge, event);
    }

    /// Advance over *source* hits, even when classification or dedup drops a row.
    Source[] page(string[] keys, string after, out string next) {
        Source[] rows;
        if (!after.length) foreach (key; keys) {
            if (auto matches = key in tail) rows ~= *matches;
        }
        auto query = Bson(["channel": Bson(channel), "replyKeys": Bson(["$in": serializeToBson(keys)])]);
        if (after.length) query["_id"] = Bson(["$gt": Bson(after)]);
        FindOptions options;
        options.limit = pageSize + 1;
        options.sort = Bson(["_id": Bson(1)]);
        options.hint = Bson("reply_lookup_v1");
        options.maxTimeMS = 3000;
        size_t examined;
        string last;
        foreach (doc; db["messages"].find(view.filter(query), options)) {
            if (examined++ == pageSize) { next = last; break; }
            last = doc["_id"].get!string;
            auto source = decode(doc);
            foreach (key; source.edge.keys()) if (keys.canFind(key)) {
                rows ~= source;
                break;
            }
        }
        return rows;
    }

    Source[] related(bool[string] wanted) {
        Source[] result;
        auto keys = wanted.keys;
        for (size_t start; start < keys.length; start += 100) {
            auto batch = keys[start .. min(start + 100, keys.length)];
            string cursor;
            do {
                string next;
                result ~= page(batch, cursor, next);
                cursor = next;
            } while (cursor.length);
        }
        return result;
    }

    // Hot rows win over their archive copies. Different origins for the same
    // identity must not join two conversations, even on different pages.
    Source[] unique(Source[] rows) {
        size_t[string] byId;
        size_t[long] byEid;
        Source[] result;
        foreach (hot; [true, false]) foreach (ref row; rows) {
            if (row.hot != hot) continue;
            auto id = row.edge.id;
            auto old = id.length ? id in byId : null;
            auto event = row.eid > 0 ? row.eid in byEid : null;
            enforce(!old || !event || *old == *event, "Ambiguous reply identity");
            if (!old) old = event;
            if (old) {
                auto previous = &result[*old];
                enforce(previous.edge.id == id && previous.edge.nick == row.edge.nick &&
                    previous.edge.parent == row.edge.parent && previous.edge.target == row.edge.target &&
                    previous.edge.chunk == row.edge.chunk && previous.edge.part == row.edge.part &&
                    previous.edge.command == row.edge.command &&
                    (previous.hot != row.hot || previous.key == row.key ||
                     (previous.t == row.t && previous.edge.text == row.edge.text)), "Ambiguous reply history");
                continue;
            }
            if (id.length) byId[id] = result.length;
            if (row.eid > 0) byEid[row.eid] = result.length;
            result ~= row;
        }
        result.sort!((a,b) => a.before(b));
        return result;
    }

    /// A part cannot be borrowed from a later sequence reusing a short ID.
    Logical[] assemble(Source[] rows) {
        bool[string] chunks, requested;
        Logical[] result;
        foreach (ref row; rows) {
            auto e = row.edge;
            if (!e.chunk.length) result ~= Logical([row], row, e.parent, e.label);
            else {
                chunks[e.chunk] = true;
                requested[row.key] = true;
            }
        }
        if (!chunks.length) return result;
        Source[][string] pending;
        foreach (part; unique(related(chunks))) {
            auto e = part.edge;
            auto key = e.chunk ~ "\0" ~ e.nick;
            if (e.part == 1) pending[key] = [];
            auto seq = key in pending;
            if (!seq) continue;
            if (seq.length + 1 != e.part || (seq.length &&
                    ((*seq)[0].edge.total != e.total || (*seq)[0].edge.hostmask != e.hostmask))) {
                pending.remove(key);
                continue;
            }
            *seq ~= part;
            if (e.part != e.total) continue;
            auto parts = *seq;
            pending.remove(key);
            bool matched;
            foreach (ref fragment; parts) if (fragment.key in requested) matched = true;
            if (!matched) continue;
            auto first = parts[0].edge;
            auto parent = e.parent.length ? e.parent : first.parent;
            if (parent == e.id) parent = null;
            if (first.edit) {
                part.edge.edit = true;
                part.edge.target = first.target;
                part.edge.id = null;
            }
            result ~= Logical(parts, part, parent, e.label.length ? e.label : first.label);
        }
        return result;
    }

    void applyState(Logical[] bases) {
        bool[string] keys;
        size_t[][string] targets;
        foreach (i, ref base; bases) {
            foreach (name; [base.last.edge.id, base.label]) {
                if (!name.length || (name in targets && targets[name][$-1] == i)) continue;
                targets[name] ~= i;
                keys["u:" ~ name] = true;
            }
        }
        auto controls = assemble(unique(related(keys)));
        controls.sort!((a,b) => a.last.before(b.last));
        foreach (ref control; controls) {
            auto edge = control.last.edge;
            auto hits = edge.target in targets;
            if (!hits) continue;
            foreach (i; *hits) {
                auto base = &bases[i];
                if (!edge.edit && edge.target != base.last.edge.id) continue;
                if (edge.redact) base.redacted = true;
                else if (edge.edit) {
                    enforce(hits.length == 1, "Ambiguous edit target");
                    base.edit = control.parts;
                } else base.reactions ~= control.last;
            }
        }
    }

    bool[string] suppressions(Logical[] bases) {
        auto repo = new HistorySuppressionRepository(db);
        SearchRow[] batch;
        string[string] servers;
        bool[string] suppressed;
        void flush() {
            if (!batch.length) return;
            foreach (key, _; repo.suppressedRows(batch, servers)) suppressed[key] = true;
            batch = null;
            servers = null;
        }
        foreach (ref base; bases) foreach (ref part; base.parts) {
            auto row = SearchRow(part.key, view.networkId, channel, part.t, part.eid, part.eid > 0);
            row.classification.msgid = part.edge.id;
            row.classification.aliases = [part.edge.id];
            if (base.label.length) row.classification.aliases ~= base.label;
            servers[part.key] = part.server;
            batch ~= row;
            if (batch.length == pageSize) flush();
        }
        flush();
        return suppressed;
    }

    // Rebuild a compact display event rather than passing through raw tags,
    // parameters (which may duplicate an old body), or deletion reasons.
    Json display(ref Source row, string parent, bool redacted) {
        auto e = row.edge;
        auto msg = Json(["c": Json(e.command), "m": Json(e.id), "n": Json(e.nick),
            "t": Json(row.t), "ch": Json(channel), "redacted": Json(redacted)]);
        if (row.eid > 0) msg["eid"] = row.eid;
        if (parent.length) msg["rp"] = parent;
        if (redacted) return msg;
        if (e.hostmask.length) msg["hm"] = e.hostmask;
        if (e.label.length) msg["l"] = e.label;
        foreach (k; ["a", "account", "px", "prefix", "se", "selfEcho", "fm", "fromMode", "b", "op"])
            if (row.event[k].type != Json.Type.undefined) msg[k] = row.event[k];
        if (e.command == "TAGMSG") {
            foreach (key; ["rx", "ux"]) {
                auto value = field(row.event, key);
                auto tag = key == "rx" ? "react" : "unreact";
                if (!value.length) value = field(row.event["tags"], "+" ~ tag);
                if (!value.length) value = field(row.event["tags"], "+draft/" ~ tag);
                if (value.length) msg[key] = value;
            }
        } else msg["x"] = e.text;
        return msg;
    }

    Json read(string mode, string[] ids, string after) {
        bool children = mode == "children";
        string[] keys;
        foreach (id; ids) keys ~= (children ? "p:" : "m:") ~ id;
        string next;
        auto rows = page(keys, after, next);
        bool[string] candidates;
        foreach (ref row; rows) if (row.edge.id.length) candidates["m:" ~ row.edge.id] = true;
        // Check all identities, not just the matching edge or this source page.
        auto resolved = assemble(unique(related(candidates)));
        Logical[] bases;
        foreach (ref base; resolved) {
            auto id = base.last.edge.id;
            if (id.length && ids.canFind(children ? base.parent : id)) bases ~= base;
        }
        bases.sort!((a,b) => a.last.before(b.last));
        applyState(bases);
        auto suppressed = suppressions(bases);
        Json[] items, messages;
        foreach (ref base; bases) {
            bool hidden;
            foreach (ref part; base.parts) if (part.key in suppressed) hidden = true;
            if (hidden && !base.redacted) continue;
            auto e = base.last.edge;
            auto item = Json(["id": Json(e.id), "nick": Json(e.nick), "t": Json(base.last.t),
                "parent": base.parent.length ? Json(base.parent) : Json(null), "redacted": Json(base.redacted)]);
            if (e.hostmask.length) item["hostmask"] = e.hostmask;
            if (base.last.eid > 0) item["eid"] = base.last.eid;
            items ~= item;
            if (children) continue;
            if (base.redacted) {
                messages ~= display(base.last, base.parent, true);
                continue;
            }
            auto parts = base.edit.length ? base.edit : base.parts;
            foreach (i, ref part; parts) {
                auto last = i + 1 == parts.length;
                auto msg = display(last ? base.last : part, last ? base.parent : part.edge.parent, false);
                if (base.edit.length) {
                    msg["x"] = part.edge.text;
                    msg["edited"] = true;
                }
                messages ~= msg;
            }
            foreach (ref reaction; base.reactions) messages ~= display(reaction, e.id, false);
        }
        return Json(["items": Json(items), "messages": Json(messages),
            "next": next.length ? Json(next) : Json(null)]);
    }
}

Json readReplyPage(ref HistoryReadScope view, string channel, Json[] hot,
        string mode, string[] ids, string after) {
    return new Reader(view, channel, hot).read(mode, ids, after);
}
