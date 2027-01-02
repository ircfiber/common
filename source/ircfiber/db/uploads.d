module ircfiber.db.uploads;

import std.datetime : Clock;
import std.uuid : randomUUID;
import std.typecons : Nullable;
import vibe.db.mongo.mongo;
import vibe.db.mongo.cursor;
import vibe.data.bson;
import vibe.core.log;
import ircfiber.db.mongo : AppMongoConnection;
import ircfiber.db.upload_category : uploadOriginalName, uploadOriginalNameExpression;

private string text(Bson doc, string field) {
    auto value = doc[field];
    return value.type == Bson.Type.string ? value.get!string : "";
}

private long number(Bson doc, string field, long fallback = 0) {
    auto value = doc[field];
    if (value.type == Bson.Type.int_) return value.get!int;
    if (value.type == Bson.Type.long_) return value.get!long;
    return fallback;
}

enum maxUploadRevisions = 100;

/// The token is a private inode name, never part of an API response.
struct UploadVersion {
    long revision;
    string filename;
    long size;
    string mimeType;
    long createdAt;
    string token;
    string sessionId;

    Bson toBson() const @trusted {
        return Bson(["revision": Bson(revision), "filename": Bson(filename),
            "size": Bson(size), "mimeType": Bson(mimeType), "createdAt": Bson(createdAt),
            "token": Bson(token), "sessionId": Bson(sessionId)]);
    }

    static UploadVersion fromBson(Bson b) @trusted {
        return UploadVersion(number(b, "revision"), text(b, "filename"), number(b, "size"),
            text(b, "mimeType"), number(b, "createdAt"), text(b, "token"), text(b, "sessionId"));
    }
}

/// One uploaded file reference; bytes may be managed locally or legacy remote.
struct UploadRecord {
    /// Upload identifier (UUID string).
    string id;               // _id (UUID string)
    /// Owning user id.
    string userId;
    /// Network the upload belongs to.
    string networkId;
    /// Buffer (channel) the upload belongs to.
    string buffer;
    /// User-edited display name.
    string filename;         // user-edited display name
    /// Original client filename.
    string originalFilename;
    /// MIME type.
    string mimeType;
    /// File size in bytes.
    long size;
    /// Image width (0 when not an image).
    long width;
    /// Image height (0 when not an image).
    long height;
    /// Postimages page URL.
    string pageUrl;
    /// Direct image URL.
    string directUrl;
    /// Thumbnail URL.
    string thumbUrl;
    /// Creation timestamp (unix ms).
    long createdAt;          // unix ms
    /// Soft-delete flag.
    bool deleted;
    string storageName;
    string sourceKey;
    long sourceSize;
    string folder;
    bool favorite;
    string[] collections;
    long revision = 1;
    long revisionAt;
    string sessionId;
    UploadVersion[] versions;
    long downloads;
    long trashedAt;
    long purgeAt;
    string trashToken;
    private Nullable!bool localProvenance;

    /// Explicit provenance; an absent legacy field must not become false on save.
    @property bool local() const { return localProvenance.get(false); }
    @property void local(bool value) { localProvenance = value; }
    @property bool hasLocalProvenance() const { return !localProvenance.isNull; }

    /// Serializes to Bson.
    Bson toBson() const @trusted {
        Bson[string] doc = [
            "_id": Bson(id), "userId": Bson(userId), "networkId": Bson(networkId),
            "buffer": Bson(buffer), "filename": Bson(filename),
            "originalFilename": Bson(originalFilename), "mimeType": Bson(mimeType),
            "size": Bson(size), "width": Bson(width), "height": Bson(height),
            "pageUrl": Bson(pageUrl), "directUrl": Bson(directUrl),
            "thumbUrl": Bson(thumbUrl), "createdAt": Bson(createdAt),
            "deleted": Bson(deleted),
        ];
        if (!localProvenance.isNull) doc["local"] = Bson(local);
        if (storageName.length) doc["storageName"] = Bson(storageName);
        if (sourceKey.length) doc["sourceKey"] = Bson(sourceKey);
        if (sourceSize) doc["sourceSize"] = Bson(sourceSize);
        if (folder.length) doc["folder"] = Bson(folder);
        if (favorite) doc["favorite"] = Bson(true);
        if (collections.length) {
            Bson[] tags;
            foreach (tag; collections) tags ~= Bson(tag);
            doc["collections"] = Bson(tags);
        }
        doc["revision"] = Bson(revision);
        if (revisionAt) doc["revisionAt"] = Bson(revisionAt);
        if (sessionId.length) doc["sessionId"] = Bson(sessionId);
        if (versions.length) {
            Bson[] history;
            foreach (ref previous; versions) history ~= previous.toBson();
            doc["versions"] = Bson(history);
        }
        if (downloads) doc["downloads"] = Bson(downloads);
        if (trashedAt) doc["trashedAt"] = Bson(trashedAt);
        if (purgeAt) doc["purgeAt"] = Bson(purgeAt);
        if (trashToken.length) doc["trashToken"] = Bson(trashToken);
        return Bson(doc);
    }

    /// Deserializes from Bson.
    static UploadRecord fromBson(Bson b) @trusted {
        UploadRecord r;
        r.id = b["_id"].get!string;
        r.userId = b["userId"].get!string;
        r.networkId = b["networkId"].get!string;
        r.buffer = b["buffer"].get!string;
        r.filename = b["filename"].get!string;
        r.originalFilename = b["originalFilename"].type == Bson.Type.string ? b["originalFilename"].get!string : "";
        r.mimeType = b["mimeType"].type == Bson.Type.string ? b["mimeType"].get!string : "";
        r.size = b["size"].get!long;
        r.width = b["width"].get!long;
        r.height = b["height"].get!long;
        r.pageUrl = b["pageUrl"].get!string;
        r.directUrl = b["directUrl"].get!string;
        r.thumbUrl = b["thumbUrl"].get!string;
        r.createdAt = b["createdAt"].get!long;
        r.deleted = b["deleted"].get!bool;
        r.storageName = text(b, "storageName");
        r.sourceKey = text(b, "sourceKey");
        r.sourceSize = number(b, "sourceSize");
        r.folder = text(b, "folder");
        r.favorite = b["favorite"].type == Bson.Type.bool_ && b["favorite"].get!bool;
        if (b["collections"].type == Bson.Type.array)
            foreach (tag; b["collections"].byValue)
                if (tag.type == Bson.Type.string) r.collections ~= tag.get!string;
        r.revision = number(b, "revision", 1);
        r.revisionAt = number(b, "revisionAt");
        r.sessionId = text(b, "sessionId");
        if (b["versions"].type == Bson.Type.array)
            foreach (previous; b["versions"].byValue)
                r.versions ~= UploadVersion.fromBson(previous);
        r.downloads = number(b, "downloads");
        r.trashedAt = number(b, "trashedAt");
        r.purgeAt = number(b, "purgeAt");
        r.trashToken = text(b, "trashToken");
        // Absent and explicitly-null both mean "no provenance": opIndex on
        // a missing key yields null-typed Bson, not undefined. Treating
        // null as false would rewrite legacy docs as explicit-false on
        // the next save (see the localProvenance invariant above).
        if (b["local"].type != Bson.Type.undefined && b["local"].type != Bson.Type.null_)
            r.local = b["local"].type == Bson.Type.bool_ && b["local"].get!bool;
        return r;
    }
}

/// Persistence for upload references; collection `uploads`.
final class UploadRepository {
    private MongoCollection collection;

    /// Constructs a repository bound to the uploads collection.
    this() {
        collection = AppMongoConnection.getDb()["uploads"];
        ensureIndexes();
    }

    private void ensureIndexes() @trusted {
        try {
            collection.createIndex(Bson(["userId": Bson(1), "createdAt": Bson(-1)]));
            collection.createIndex(Bson(["storageName": Bson(1)]));
            auto identity = Bson.emptyObject;
            foreach (field; ["userId", "deleted", "sourceKey", "sourceSize"])
                identity[field] = Bson(1);
            collection.createIndex(identity);
            auto expiry = Bson.emptyObject;
            expiry["deleted"] = Bson(1);
            expiry["purgeAt"] = Bson(1);
            collection.createIndex(expiry);
        } catch (Exception e) {
            logWarn("Failed to create uploads index: %s", e.msg);
        }
    }

    /// Inserts an upload record.
    void insert(UploadRecord r) @trusted {
        collection.insertOne(r.toBson());
    }

    /// Newest-first page of a user's non-deleted uploads.
    UploadRecord[] listByUser(string userId, long beforeMs, int limit) @trusted {
        auto query = Bson([
            "userId": Bson(userId),
            "deleted": Bson(false),
            "createdAt": Bson(["$lt": Bson(beforeMs)]),
        ]);
        FindOptions opts;
        opts.sort = Bson(["createdAt": Bson(-1)]);
        opts.limit = limit;
        UploadRecord[] result;
        foreach (doc; collection.find(query, opts)) result ~= UploadRecord.fromBson(doc);
        return result;
    }

    /// Offset-paginated page of a user's non-deleted uploads.
    UploadRecord[] pageByUser(string userId, int offset, int limit) @trusted {
        auto query = Bson(["userId": Bson(userId), "deleted": Bson(false)]);
        FindOptions opts;
        opts.sort = Bson(["createdAt": Bson(-1)]);
        opts.skip = offset;
        opts.limit = limit;
        UploadRecord[] result;
        foreach (doc; collection.find(query, opts)) result ~= UploadRecord.fromBson(doc);
        return result;
    }

    /// Count of a user's non-deleted uploads (for pagination).
    long countByUser(string userId) @trusted {
        auto query = Bson(["userId": Bson(userId), "deleted": Bson(false)]);
        return collection.countDocuments(query);
    }

    /// Fetches a single upload record by id, scoped to userId.
    /// Returns UploadRecord.init if not found or not owned by the user.
    /// Includes deleted records so callers can inspect URLs before hard-deleting.
    UploadRecord getById(string userId, string id) @trusted {
        auto doc = collection.findOne(Bson(["_id": Bson(id), "userId": Bson(userId)]));
        if (doc.isNull) return UploadRecord.init;
        return UploadRecord.fromBson(doc);
    }

    /// Live owner-scoped lookup for all library operations.
    UploadRecord getLiveById(string userId, string id) @trusted {
        auto doc = collection.findOne(liveFilter(userId, id));
        return doc.isNull ? UploadRecord.init : UploadRecord.fromBson(doc);
    }

    private Bson liveFilter(string userId, string id) @trusted {
        return Bson(["_id": Bson(id), "userId": Bson(userId), "deleted": Bson(false)]);
    }

    /// Count of ALL user uploads (including soft-deleted), for admin cleanup.
    long countAllByUser(string userId) @trusted {
        return collection.countDocuments(Bson(["userId": Bson(userId)]));
    }

    /// Returns ALL uploads for a user regardless of deleted status (admin use).
    UploadRecord[] listAllByUser(string userId) @trusted {
        auto query = Bson(["userId": Bson(userId)]);
        FindOptions opts;
        opts.sort = Bson(["createdAt": Bson(-1)]);
        UploadRecord[] result;
        foreach (doc; collection.find(query, opts)) result ~= UploadRecord.fromBson(doc);
        return result;
    }

    /// Paginated list of ALL uploads across all users (admin use).
    UploadRecord[] listAll(int offset, int limit) @trusted {
        FindOptions opts;
        opts.sort = Bson(["createdAt": Bson(-1)]);
        opts.skip = offset;
        opts.limit = limit;
        UploadRecord[] result;
        foreach (doc; collection.find(Bson.emptyObject, opts)) result ~= UploadRecord.fromBson(doc);
        return result;
    }

    /// Count all uploads across all users (admin use).
    long countAll() @trusted {
        return collection.countDocuments(Bson.emptyObject);
    }

    /// Permanently removes the upload document from MongoDB.
    /// Returns false if the document wasn't found or didn't belong to the user.
    /// Note: callers should remove the local file BEFORE calling this.
    bool hardDelete(string userId, string id) @trusted {
        auto res = collection.deleteOne(
            Bson(["_id": Bson(id), "userId": Bson(userId)]));
        return res.deletedCount > 0;
    }

    /// Only the managed URL handler calls this, after streaming a download.
    void countDownload(string storageName) @trusted {
        collection.updateOne(Bson(["storageName": Bson(storageName), "deleted": Bson(false),
            "local": Bson(["$ne": Bson(false)])]),
            Bson(["$inc": Bson(["downloads": Bson(1L)])]));
    }

    private Bson revisionFilter(ref UploadRecord before) {
        auto query = liveFilter(before.userId, before.id);
        query["deleted"] = Bson(before.deleted);
        query["revision"] = before.revision == 1
            ? Bson(["$in": Bson([Bson(1L), Bson(null)])]) : Bson(before.revision);
        if (before.deleted) query["trashedAt"] = Bson(before.trashedAt);
        return query;
    }

    bool setTrash(ref UploadRecord before, long trashedAt, long purgeAt, string token, string name) {
        auto fields = Bson(["deleted": Bson(trashedAt != 0), "trashedAt": Bson(trashedAt),
            "purgeAt": Bson(purgeAt), "trashToken": Bson(token)]);
        if (name.length) fields["storageName"] = Bson(name);
        return collection.updateOne(revisionFilter(before), Bson(["$set": fields])).matchedCount > 0;
    }

    UploadRecord[] expiredTrash(long now, int limit = 100) {
        FindOptions opts;
        opts.limit = limit;
        opts.sort = Bson(["purgeAt": Bson(1)]);
        auto query = Bson(["deleted": Bson(true), "trashedAt": Bson(["$gt": Bson(0L)]),
            "purgeAt": Bson(["$gt": Bson(0L), "$lte": Bson(now)])]);
        UploadRecord[] result;
        foreach (doc; collection.find(query, opts)) result ~= UploadRecord.fromBson(doc);
        return result;
    }

    /// Metadata-only rename; freeze the legacy original-name fallback atomically.
    /// Matched rather than modified count makes an unchanged name successful.
    bool rename(string userId, string id, string filename) @trusted {
        auto fields = Bson([
            "filename": Bson(["$literal": Bson(filename)]),
            "originalFilename": uploadOriginalNameExpression(),
        ]);
        return collection.updateOne(liveFilter(userId, id),
            Bson([Bson(["$set": fields])])).matchedCount > 0;
    }

    /// Only content metadata changes. Concurrent organizer changes and download
    /// increments survive. Legacy display-name fallback freezes on the first edit.
    bool appendRevision(ref UploadRecord before, ref UploadRecord after, UploadVersion prior) {
        if (before.deleted || before.revision >= maxUploadRevisions ||
                before.versions.length >= maxUploadRevisions - 1) return false;
        auto fields = Bson(["filename": Bson(after.filename), "size": Bson(after.size),
            "width": Bson(after.width), "height": Bson(after.height),
            "originalFilename": Bson(uploadOriginalName(before.originalFilename, before.directUrl, before.filename)),
            "storageName": Bson(after.storageName), "sourceKey": Bson(after.sourceKey),
            "sourceSize": Bson(after.sourceSize), "sessionId": Bson(after.sessionId),
            "revision": Bson(before.revision + 1), "revisionAt": Bson(after.revisionAt)]);
        return collection.updateOne(revisionFilter(before),
            Bson(["$set": fields, "$push": Bson(["versions": prior.toBson()])])).matchedCount > 0;
    }
}

@("UploadRepository revisions preserve classification and reject stale writes")
unittest {
    import ircfiber.testing.isolated_db : connectIsolatedTestMongo;
    if (!connectIsolatedTestMongo("UploadRepository.appendRevision")) return;
    auto repo = new UploadRepository();
    UploadRecord r;
    r.id = randomUUID().toString();
    r.userId = randomUUID().toString();
    r.filename = "test.py";
    r.mimeType = "text/x-python";
    r.size = 10;
    r.directUrl = "http://localhost:8090/uploads/abc.py";
    r.createdAt = Clock.currTime.toUnixTime * 1000;
    repo.insert(r);
    scope(exit) repo.hardDelete(r.userId, r.id);
    auto next = r;
    next.filename = "new.py";
    next.size = 11;
    auto prior = UploadVersion(1, r.filename, r.size, r.mimeType, r.createdAt, randomUUID().toString());
    assert(repo.appendRevision(r, next, prior));
    assert(!repo.appendRevision(r, next, prior));
    auto fetched = repo.getById(r.userId, r.id);
    assert(fetched.filename == "new.py");
    assert(fetched.size == 11);
    assert(fetched.originalFilename == "test.py"); // final legacy fallback frozen
    assert(fetched.revision == 2 && fetched.versions == [prior]);
    assert(repo.rename(r.userId, r.id, "$literal.py"));
    assert(repo.rename(r.userId, r.id, "$literal.py"));
    auto renamed = repo.getLiveById(r.userId, r.id);
    assert(renamed.filename == "$literal.py");
    assert(renamed.originalFilename == "test.py");
    assert(renamed.directUrl == r.directUrl && renamed.mimeType == r.mimeType);
    assert(!repo.rename(randomUUID().toString(), r.id, "other.py"));
    fetched.userId = randomUUID().toString();
    assert(!repo.appendRevision(fetched, next, prior));
}

@("UploadRecord round-trips through Bson")
unittest {
    UploadRecord r;
    r.id = randomUUID().toString();
    r.userId = randomUUID().toString();
    r.networkId = "net1";
    r.buffer = "#chan";
    r.filename = "cat.png";
    r.originalFilename = "IMG_001.png";
    r.mimeType = "image/png";
    r.size = 12_345;
    r.pageUrl = "https://postimg.cc/A";
    r.directUrl = "https://i.postimg.cc/A/cat.png";
    r.createdAt = 1_765_000_000_000;
    auto b = r.toBson();
    const back = UploadRecord.fromBson(b);
    assert(back == r);
    assert(b["deleted"].get!bool == false);
    // Absent key reads back null-typed (not undefined) via opIndex.
    assert(b["local"].type == Bson.Type.undefined || b["local"].type == Bson.Type.null_);
    assert(!back.hasLocalProvenance);
    r.local = true;
    r.storageName = "0123456789abcdef0123456789abcdef.png";
    r.sourceKey = "abc";
    r.sourceSize = 95;
    r.folder = "images/cats";
    r.favorite = true;
    r.collections = ["Pets", "Favorites"];
    r.revision = 2;
    r.sessionId = randomUUID().toString();
    r.revisionAt = 98;
    r.versions = [UploadVersion(1, "tiny.png", 78, "image/png", 91, randomUUID().toString())];
    r.downloads = 4;
    r.trashedAt = 99;
    r.purgeAt = 100;
    r.trashToken = randomUUID().toString();
    auto managed = UploadRecord.fromBson(r.toBson());
    assert(managed == r);
    assert(managed.local && managed.hasLocalProvenance);
    r.local = false;
    auto remote = UploadRecord.fromBson(r.toBson());
    assert(!remote.local && remote.hasLocalProvenance);
    assert(remote.toBson()["local"].type == Bson.Type.bool_);
}

@("UploadRepository library mutations reject deleted records")
unittest {
    import ircfiber.testing.isolated_db : connectIsolatedTestMongo;
    if (!connectIsolatedTestMongo("UploadRepository.liveMutations")) return;
    auto repo = new UploadRepository();
    UploadRecord record;
    record.id = randomUUID().toString();
    record.userId = randomUUID().toString();
    record.filename = "deleted.txt";
    record.deleted = true;
    repo.insert(record);
    scope(exit) repo.hardDelete(record.userId, record.id);
    assert(repo.getLiveById(record.userId, record.id).id.length == 0);
    auto stale = record;
    stale.deleted = false;
    assert(!repo.appendRevision(stale, record, UploadVersion.init));
    assert(!repo.rename(record.userId, record.id, "changed.txt"));
    assert(repo.getById(record.userId, record.id).filename == "deleted.txt");
}
