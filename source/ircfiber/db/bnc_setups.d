/// Inactive module profiles are account-private. The engine, preferences,
/// websocket and IRC discovery paths never read this collection.
module ircfiber.db.bnc_setups;

import ircfiber.db.mongo : AppMongoConnection;
import std.algorithm : canFind;
import std.datetime : Clock;
import std.string : toLower;
import std.uuid : randomUUID;
import vibe.data.bson : Bson;
import vibe.data.json : Json, parseJsonString;
import vibe.db.mongo.cursor : FindOptions;
import vibe.db.mongo.mongo : MongoCollection;

private MongoCollection collection() @trusted {
    return AppMongoConnection.getDb()["bnc_module_setups"];
}

// The immutable owner/network are canonical UUIDs and name is a catalog key.
// Prefix ranges on the unique _id index keep discovery independent of the
// number of accounts and avoid loading any private payloads for a directory.
private Bson ownerFilter(string owner) {
    return Bson(["_id": Bson(["$gte": Bson(owner ~ ":"), "$lt": Bson(owner ~ ";")])]);
}

struct BncSetupRecord {
    string owner, network, name;
    string revision;
    Json payload;

    private string id() const { return owner ~ ":" ~ network ~ ":" ~ name; }

    static BncSetupRecord load(string owner, string network, string name) {
        auto record = BncSetupRecord(owner, network, name);
        auto row = collection().findOne(Bson(["_id": Bson(record.id())]));
        if (!row.isNull) {
            record.revision = row["revision"].get!string;
            record.payload = parseJsonString(row["payload"].get!string);
        }
        return record;
    }

    private Bson available() const {
        return Bson(["_id": Bson(id()), "revision": Bson(revision),
            "busyUntil": Bson(["$lte": Bson(Clock.currTime.toUnixTime!long)])]);
    }

    /// Replacing a stale or claimed draft is a conflict, not an upsert.
    /// Random versions also prevent delete/recreate ABA across two devices.
    bool save(Json data, bool claim = false) {
        const text = data.toString();
        const next = randomUUID().toString();
        auto fields = Bson(["name": Bson(name), "network": Bson(network), "revision": Bson(next),
            "busyUntil": Bson(claim ? Clock.currTime.toUnixTime!long + 60 : 0L), "payload": Bson(text)]);
        if (!revision.length) {
            fields["_id"] = Bson(id());
            try collection().insertOne(fields);
            catch (Exception e) {
                if (e.msg.canFind("E11000")) return false;
                throw e;
            }
        } else if (!collection().updateOne(available(), Bson(["$set": fields])).matchedCount) return false;
        revision = next;
        payload = data;
        return true;
    }

    bool discard() { return !!collection().deleteOne(available()).deletedCount; }

    /// Never consume another editor's draft, even after a stalled activation.
    bool finish(bool applied) {
        auto mine = Bson(["_id": Bson(id()), "revision": Bson(revision)]);
        if (applied) return !!collection().deleteOne(mine).deletedCount;
        return !!collection().updateOne(mine, Bson(["$set": Bson(["busyUntil": Bson(0L)])])).matchedCount;
    }
}

string[][string] savedBncModules(string owner) {
    FindOptions opts;
    opts.projection = Bson(["name": Bson(1), "network": Bson(1), "_id": Bson(0)]);
    string[][string] scopes;
    foreach (row; collection().find(ownerFilter(owner), opts)) {
        const network = row["network"].get!string;
        scopes[row["name"].get!string] ~= network.length ? network : "account";
    }
    return scopes;
}

void deleteOwnerBncSetups(string owner) {
    collection().deleteMany(ownerFilter(owner));
}

/// Prune only the discarded network or app. Other devices in the same
/// account-wide module must retain their pending setup.
size_t forgetBncSetupTargets(string owner, string network, string client) {
    size_t changedRecords;
    if (network.length) {
        const prefix = owner ~ ":" ~ network;
        collection().deleteMany(Bson(["_id": Bson(["$gte": Bson(prefix ~ ":"), "$lt": Bson(prefix ~ ";")])]));
    }
    const folded = client.toLower();
    foreach (name; ["chanfilter", "clientbuffer", "playback"]) {
        if (!client.length && name != "chanfilter") continue;
        auto record = BncSetupRecord.load(owner, "", name);
        if (!record.revision.length) continue;
        auto data = record.payload;
        bool changed;
        if (name == "chanfilter") {
            auto kept = Json.emptyArray;
            foreach (view; data["views"]) {
                if ((network.length && view["networkId"].get!string == network) ||
                    (client.length && view["clientId"].get!string.toLower() == folded)) changed = true;
                else kept ~= view;
            }
            data["views"] = kept;
        }
        auto profile = data["profile"];
        const key = name == "chanfilter" ? "clients" : "devices";
        if (client.length && profile[key].type == Json.Type.array) {
            auto kept = Json.emptyArray;
            foreach (row; profile[key]) {
                const id = name == "chanfilter" ? row.get!string : row["id"].get!string;
                if (id.toLower() == folded) changed = true;
                else kept ~= row;
            }
            profile[key] = kept;
            data["profile"] = profile;
        }
        if (!changed) continue;
        if (!record.save(data)) throw new Exception("The saved app setup changed. Refresh and retry.");
        ++changedRecords;
    }
    return changedRecords;
}
