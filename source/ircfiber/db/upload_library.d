module ircfiber.db.upload_library;

import std.array : appender;
import std.algorithm : canFind, sort, splitter;
import std.exception : enforce;
import std.string : strip;
import vibe.data.bson;
import vibe.data.json : Json;
import vibe.db.mongo.mongo;
import vibe.db.mongo.cursor;
import ircfiber.db.mongo : AppMongoConnection;
import ircfiber.db.upload_category : uploadCategoryExpression, uploadOriginalNameExpression, uploadLocalExpression;

enum libraryCategories = ["image", "video", "audio", "text", "document", "archive", "other"];

struct LibraryFilters {
    string view = "all";
    string folder;
    string collection;
    string channel;
    string uploader;
    long fromMs;
    long toMs = long.max;
    string ownerHandle; // Authenticated user, never a query parameter.
}

bool normalizeUploadTag(string raw, out string name) {
    import std.utf : validate, UTFException;
    try { validate(raw); }
    catch (UTFException) { return false; }
    foreach (dchar c; raw)
        if (c == '/' || c == '\\' || c < 32 || (c >= 127 && c <= 159)) return false;
    auto trimmed = raw.strip;
    if (!trimmed.length || trimmed == "." || trimmed == "..") return false;
    size_t length;
    foreach (dchar c; trimmed) if (++length > 100) return false;
    name = trimmed;
    return true;
}

/// Logical labels only; these strings never enter filesystem paths.
bool normalizeUploadFolder(string raw, out string folder) {
    if (raw.length > 1024) return false;
    if (!raw.length) return true;
    import std.utf : validate, UTFException;
    try { validate(raw); }
    catch (UTFException) { return false; }
    auto path = appender!string();
    foreach (segment; raw.splitter('/')) {
        string name;
        if (!normalizeUploadTag(segment, name)) return false;
        if (path.data.length) path.put('/');
        path.put(name);
    }
    folder = path.data;
    return true;
}

bool validLibraryFilters(ref LibraryFilters filters) {
    if (!["all", "saved", "favorites", "folder", "collection", "trash"].canFind(filters.view)
        || filters.fromMs < 0 || filters.fromMs >= filters.toMs
        || filters.channel.length > 1024 || filters.uploader.length > 1024
        || filters.channel.canFind('\0') || filters.uploader.canFind('\0')) return false;
    string folder, tag;
    if (!normalizeUploadFolder(filters.folder, folder)) return false;
    if ((filters.collection.length || filters.view == "collection")
        && !normalizeUploadTag(filters.collection, tag)) return false;
    filters.folder = folder;
    filters.collection = tag;
    return true;
}

void ensureSavedFileIndexes(MongoDatabase db) @trusted {
    IndexOptions options;
    options.unique = true;
    auto key = Bson.emptyObject;
    key["userId"] = Bson(1);
    key["storageName"] = Bson(1);
    db["saved_files"].createIndex(key, options);
    db["saved_files"].createIndex(Bson(["storageName": Bson(1)]));
}

void removeSavedReferences(MongoDatabase db, string storageName) @trusted {
    if (storageName.length)
        db["saved_files"].deleteMany(Bson(["storageName": Bson(storageName)]));
}

void removeAccountBookmarks(MongoDatabase db, string ownerId) @trusted {
    enforce(ownerId.length, "Missing bookmark owner");
    db["saved_files"].deleteMany(Bson(["userId": Bson(ownerId)]));
}

/// Counts cover the whole live library. Filtered counts include all current
/// filters except category, so switching types doesn't hide the alternatives.
Json uploadLibraryPage(string owner, string type = "all", string q = "", int offset = 0,
        int limit = 25, LibraryFilters filters = LibraryFilters.init) @trusted {
    enforce(owner.length != 0, "An upload library owner is required");
    enforce(type == "all" || libraryCategories.canFind(type), "Invalid upload library type");
    enforce(validLibraryFilters(filters) && q.length <= 1024 && !q.canFind('\0'), "Invalid library filters");
    enforce(offset >= 0, "Invalid upload library offset");
    enforce(limit >= 1 && limit <= 100, "Invalid upload library limit");

    AggregateOptions options;
    options.maxTimeMS = 10_000;
    auto result = emptyPage();
    auto uploads = AppMongoConnection.getDb()["uploads"];
    auto stages = libraryPipeline(owner, type, q, offset, limit, filters);
    foreach (doc; uploads.aggregate!Bson(stages, options)) {
        foreach (field; ["counts", "filteredCounts"]) {
            foreach (counts; doc[field]) {
                result[field]["all"] = Json(readNumber(counts["all"]));
                foreach (key; libraryCategories)
                    result[field][key] = Json(readNumber(counts[key]));
            }
        }
        result["total"] = result["filteredCounts"][type];
        long live, trash, versions;
        foreach (group; doc["usage"]) {
            auto current = readNumber(group["liveBytes"]);
            auto deleted = readNumber(group["trashBytes"]);
            auto prior = readNumber(group["versionBytes"]);
            live += current;
            trash += deleted;
            versions += prior;
            result["usage"]["byType"][group["_id"].get!string] = Json(current + deleted + prior);
        }
        result["usage"]["liveBytes"] = Json(live);
        result["usage"]["trashBytes"] = Json(trash);
        result["usage"]["versionBytes"] = Json(versions);
        foreach (field; ["folders", "collections"]) {
            bool[string] values;
            foreach (item; doc[field]) {
                auto value = item["_id"].get!string;
                if (!value.length) continue;
                values[value] = true;
                if (field == "folders")
                    foreach (i, c; value) if (c == '/') values[value[0 .. i]] = true;
            }
            foreach (value; values.keys.sort) result[field] ~= Json(value);
        }
        auto entries = new Json[doc["entries"].length];
        size_t index;
        foreach (entry; doc["entries"]) entries[index++] = summaryJson(entry);
        result["entries"] = Json(entries);
    }
    return result;
}

private Json emptyPage() {
    auto result = Json.emptyObject;
    foreach (key; ["entries", "folders", "collections"]) result[key] = Json.emptyArray;
    result["total"] = Json(0L);
    foreach (field; ["counts", "filteredCounts"]) {
        auto counts = Json.emptyObject;
        counts["all"] = Json(0L);
        foreach (key; libraryCategories) counts[key] = Json(0L);
        result[field] = counts;
    }
    auto byType = Json.emptyObject;
    foreach (key; libraryCategories) byType[key] = Json(0L);
    result["usage"] = Json(["liveBytes": Json(0L), "trashBytes": Json(0L),
        "versionBytes": Json(0L), "byType": byType]);
    return result;
}

private Bson literal(Bson value) { return Bson(["$literal": value]); }

private Bson fileProjection(bool saved, string handle) {
    auto fields = Bson([
        "_id": Bson(1), "kind": Bson(saved ? "saved" : "upload"),
        "category": uploadCategoryExpression(), "name": ifNull("$filename", Bson("")),
        "originalName": uploadOriginalNameExpression(), "mimeType": ifNull("$mimeType", Bson("")),
        "size": ifNull("$size", Bson(0L)), "url": ifNull("$directUrl", Bson("")),
        "createdAt": ifNull("$createdAt", Bson(0L)), "networkId": ifNull("$networkId", Bson("")),
        "buffer": ifNull("$buffer", Bson("")), "folder": ifNull("$folder", Bson("")),
        "favorite": ifNull("$favorite", Bson(false)), "collections": ifNull("$collections", Bson.emptyArray),
        "uploader": saved ? ifNull("$sender", Bson("")) : literal(Bson(handle)),
        "uploaderSource": Bson(saved ? "sender" : "owner"),
    ]);
    if (saved) {
        // Internal key for the capped page lookup only, never a response field.
        fields["sourceId"] = Bson(1);
        fields["deleted"] = literal(Bson(false));
        fields["thumbUrl"] = literal(Bson(""));
    } else {
        fields["deleted"] = Bson(1);
        fields["thumbUrl"] = ifNull("$thumbUrl", Bson(""));
        fields["local"] = uploadLocalExpression();
        fields["legacyLocal"] = Bson(["$in": Bson([Bson(["$type": Bson("$local")]),
            Bson([Bson("missing"), Bson("null")])])]);
        fields["revision"] = ifNull("$revision", Bson(1L));
        foreach (field; ["downloads", "trashedAt", "purgeAt"])
            fields[field] = ifNull("$" ~ field, Bson(0L));
        fields["versionBytes"] = Bson(["$sum": Bson("$versions.size")]);
        // Legacy entries are only counted once their local storage has been
        // verified in the managed-name backfill. A matching URL is not proof.
        fields["managed"] = ifNull("$local", Bson(["$ne": Bson([
            ifNull("$storageName", Bson("")), Bson("")])]));
    }
    return fields;
}

private Bson regexFilter(string query, bool exact = false) {
    auto pattern = literalNamePattern(query);
    if (exact) pattern = `\A` ~ pattern ~ `\z`;
    return Bson(["$regex": Bson(pattern), "$options": Bson("i")]);
}

private Bson pageFilter(string q, LibraryFilters filters) {
    auto filter = Bson(["deleted": Bson(filters.view == "trash")]);
    switch (filters.view) {
        case "saved": filter["kind"] = Bson("saved"); break;
        case "favorites": filter["favorite"] = Bson(true); break;
        case "folder": filter["folder"] = Bson(filters.folder); break;
        case "collection": filter["collections"] = Bson(filters.collection); break;
        default: break;
    }
    if (filters.channel.length) filter["buffer"] = regexFilter(filters.channel, true);
    if (filters.uploader.length) filter["uploader"] = regexFilter(filters.uploader, true);
    if (filters.fromMs || filters.toMs != long.max)
        filter["createdAt"] = Bson(["$gte": Bson(filters.fromMs), "$lt": Bson(filters.toMs)]);
    if (q.strip.length) {
        auto search = regexFilter(q.strip);
        filter["$or"] = Bson([Bson(["name": search]), Bson(["originalName": search])]);
    }
    return filter;
}

/// Drop bodies and private metadata before the union/facet. Only live rows
/// and real bin entries participate; legacy tombstones never reappear.
private Bson[] libraryPipeline(string owner, string type, string q, int offset, int limit,
        LibraryFilters filters) @trusted {
    auto owned = Bson(["userId": Bson(owner), "deleted": Bson(false)]);
    auto pasteName = ifNull("$name", Bson(""));
    auto pasteContent = ifNull("$content", Bson(""));
    Bson[] pasteStages = [
        Bson(["$match": owned]),
        Bson(["$project": Bson([
            "_id": Bson(1), "kind": Bson("paste"), "category": Bson("text"),
            "name": pasteName, "originalName": pasteName,
            "createdAt": ifNull("$createdAt", Bson(0L)), "deleted": Bson(1),
            "size": Bson(["$strLenBytes": pasteContent]), "mimeType": Bson("text/plain"),
            "syntax": ifNull("$syntax", Bson("text")), "lines": ifNull("$lines", Bson(1L)),
            "excerpt": Bson(["$substrCP": Bson([pasteContent, Bson(0), Bson(1500)])]),
            "local": literal(Bson(false)), "uploader": literal(Bson(filters.ownerHandle)),
            "uploaderSource": Bson("owner"), "networkId": ifNull("$networkId", Bson("")),
            "buffer": ifNull("$buffer", Bson("")),
        ])]),
    ];
    Bson[] savedStages = [
        Bson(["$match": Bson(["userId": Bson(owner)])]),
        Bson(["$project": fileProjection(true, "")]),
    ];
    Bson[] pipeline = [
        Bson(["$match": Bson(["userId": Bson(owner), "$or": Bson([
            Bson(["deleted": Bson(false)]),
            Bson(["deleted": Bson(true), "trashedAt": Bson(["$gt": Bson(0L)])]),
        ])])]),
        Bson(["$project": fileProjection(false, filters.ownerHandle)]),
        Bson(["$unionWith": Bson(["coll": Bson("pastebins"), "pipeline": Bson(pasteStages)])]),
        Bson(["$unionWith": Bson(["coll": Bson("saved_files"), "pipeline": Bson(savedStages)])]),
    ];

    auto filter = pageFilter(q, filters);
    auto match = Bson(["$match": filter]);
    // Bson associative arrays do not preserve sort priority; insert in order.
    auto sort = Bson.emptyObject;
    sort["createdAt"] = Bson(-1);
    sort["kind"] = Bson(1);
    sort["_id"] = Bson(1);
    Bson[] entries = [match];
    if (type != "all") entries ~= Bson(["$match": Bson(["category": Bson(type)])]);
    entries ~= Bson(["$sort": sort]);
    if (offset > 0) entries ~= Bson(["$skip": Bson(offset)]);
    entries ~= Bson(["$limit": Bson(limit)]);
    // Resolve at most one exact retained source per visible bookmark. Never
    // pull another owner's filename, history, context, or counters into a page.
    entries ~= Bson(["$lookup": Bson([
        "from": Bson("uploads"), "as": Bson("publicSource"),
        "let": Bson(["source": ifNull("$sourceId", Bson(""))]),
        "pipeline": Bson([
            Bson(["$match": Bson(["$expr": Bson(["$eq": Bson([Bson("$_id"), Bson("$$source")])]),
                "deleted": Bson(false), "local": Bson(["$ne": Bson(false)])])]),
            Bson(["$project": Bson(["_id": Bson(0), "size": Bson(1)])]),
        ]),
    ])]);

    auto counts = Bson.emptyObject;
    counts["_id"] = Bson(null);
    counts["all"] = Bson(["$sum": Bson(1)]);
    foreach (category; libraryCategories)
        counts[category] = Bson(["$sum": Bson(["$cond": Bson([
            Bson(["$eq": Bson([Bson("$category"), Bson(category)])]), Bson(1), Bson(0),
        ])])]);
    auto live = Bson(["$match": Bson(["deleted": Bson(false)])]);
    auto usage = Bson([
        "_id": Bson("$category"), "versionBytes": Bson(["$sum": Bson("$versionBytes")]),
        "liveBytes": Bson(["$sum": Bson(["$cond": Bson([Bson("$deleted"), Bson(0L), Bson("$size")])])]),
        "trashBytes": Bson(["$sum": Bson(["$cond": Bson([Bson("$deleted"), Bson("$size"), Bson(0L)])])]),
    ]);
    pipeline ~= Bson(["$facet": Bson([
        "counts": Bson([live, Bson(["$group": counts])]),
        "filteredCounts": Bson([match, Bson(["$group": counts])]),
        "entries": Bson(entries),
        "folders": Bson([live, Bson(["$match": Bson(["folder": Bson(["$gt": Bson("")])])]),
            Bson(["$group": Bson(["_id": Bson("$folder")])])]),
        "collections": Bson([live, Bson(["$unwind": Bson("$collections")]),
            Bson(["$group": Bson(["_id": Bson("$collections")])])]),
        "usage": Bson([Bson(["$match": Bson(["managed": Bson(true)])]), Bson(["$group": usage])]),
    ])]);
    return pipeline;
}

private Bson ifNull(string field, Bson fallback) @trusted {
    return Bson(["$ifNull": Bson([Bson(field), fallback])]);
}

/// Escape regex syntax, not filenames: a search for `[` must match a literal
/// bracket and never become an invalid pattern or an arbitrary regex query.
private string literalNamePattern(string name) {
    auto pattern = appender!string();
    pattern.reserve(name.length);
    foreach (char c; name) {
        switch (c) {
            case '\\': case '^': case '$': case '.': case '|': case '?':
            case '*': case '+': case '(': case ')': case '[': case ']':
            case '{': case '}': pattern.put('\\'); break;
            default: break;
        }
        pattern.put(c);
    }
    return pattern.data;
}

/// Exact path lookup for managed names not yet populated by the backfill.
string legacyLibraryUrlPattern(string name) {
    return `\A(?:https?://[^/?#]+)?/uploads/` ~ literalNamePattern(name) ~ `(?:[?#][\s\S]*)?\z`;
}
private long readNumber(const Bson value) @trusted {
    switch (value.type) with (Bson.Type) {
        case int_: return value.get!int;
        case long_: return value.get!long;
        case double_: return cast(long) value.get!double;
        default: return 0;
    }
}

private Json summaryJson(Bson entry) @trusted {
    auto result = Json.emptyObject;
    result["id"] = Json(entry["_id"].get!string);
    foreach (key; ["kind", "category", "name", "mimeType", "originalName"])
        result[key] = Json(entry[key].get!string);
    result["createdAt"] = Json(readNumber(entry["createdAt"]));
    result["size"] = Json(readNumber(entry["size"]));
    foreach (key; ["networkId", "buffer", "uploader", "uploaderSource"])
        result[key] = Json(entry[key].get!string);
    const kind = entry["kind"].get!string;
    if (kind == "paste") {
        result["local"] = Json(false);
        result["syntax"] = Json(entry["syntax"].get!string);
        result["lines"] = Json(readNumber(entry["lines"]));
        result["excerpt"] = Json(entry["excerpt"].get!string);
    } else {
        foreach (key; ["url", "thumbUrl", "folder"]) result[key] = Json(entry[key].get!string);
        result["favorite"] = Json(entry["favorite"].get!bool);
        result["collections"] = Json.emptyArray;
        foreach (tag; entry["collections"]) result["collections"] ~= Json(tag.get!string);
        if (kind == "upload") {
            result["local"] = Json(entry["local"].get!bool);
            result["legacyLocal"] = Json(entry["legacyLocal"].get!bool);
            foreach (key; ["revision", "downloads", "trashedAt", "purgeAt"])
                result[key] = Json(readNumber(entry[key]));
        } else {
            result["local"] = Json(false);
            foreach (source; entry["publicSource"]) {
                result["size"] = Json(readNumber(source["size"]));
                result["local"] = Json(true);
            }
        }
    }
    return result;
}

@("Logical folders and tags reject path tricks, control characters, bad UTF-8 and oversized values")
unittest {
    import std.array : replicate;
    string folder, tag;
    assert(normalizeUploadFolder("", folder) && folder == "");
    assert(normalizeUploadFolder(" Team / 季節 ", folder) && folder == "Team/季節");
    foreach (bad; ["/root", "root/", "a//b", "a/ /b", "a/.", "a/ .. /b", "a\\b",
            "a/\0b", "a\n/b", "bad/\u0085", "bad/\xc0", "bad/" ~ "a".replicate(101)])
        assert(!normalizeUploadFolder(bad, folder));
    assert(normalizeUploadTag("中".replicate(100), tag));
    assert(!normalizeUploadTag("中".replicate(101), tag));
    assert(!normalizeUploadFolder(("中".replicate(100) ~ "/").replicate(4) ~ "z", folder));
    foreach (bad; ["", ".", "..", "/tag", "tag\\", "a/b", "a\n", "a\x7f", "\xc0"])
        assert(!normalizeUploadTag(bad, tag));
}

@("Upload library searches escape every regex metacharacter")
unittest {
    assert(literalNamePattern(`a[b].*+(x)?|^${y}\`) == `a\[b\]\.\*\+\(x\)\?\|\^\$\{y\}\\`);
    assert(literalNamePattern("résumé.py") == "résumé\\.py");
}

@("Upload library rejects invalid query values before database access")
unittest {
    import std.exception : assertThrown;
    assertThrown(uploadLibraryPage("", "all"));
    assertThrown(uploadLibraryPage("owner", "pdf"));
    assertThrown(uploadLibraryPage("owner", "all", "", -1));
    assertThrown(uploadLibraryPage("owner", "all", "", 0, 0));
    assertThrown(uploadLibraryPage("owner", "all", "", 0, 101));
}

@("Upload library unions owner stores before filtering, counting and deterministic pagination")
unittest {
    import ircfiber.testing.isolated_db : connectIsolatedTestMongo;
    import std.format : format;
    import std.uuid : randomUUID;
    const owner = randomUUID().toString();
    const otherOwner = randomUUID().toString();
    if (!connectIsolatedTestMongo("uploadLibraryPage", "files_page_" ~ owner ~ "_test")) return;
    auto db = AppMongoConnection.getDb();
    scope(exit) db.runCommandChecked(Bson(["dropDatabase": Bson(1)]));
    auto uploads = db["uploads"];
    auto pastes = db["pastebins"];
    // All text records tie on time: kind and id must decide every page.
    foreach (i; 0 .. 30) {
        auto upload = Bson([
            "_id": Bson(owner ~ format("-%02d", i)), "userId": Bson(owner), "deleted": Bson(false),
            "filename": Bson(i == 29 ? "late[match].py" : format("code-%02d.py", i)),
            "originalFilename": Bson("stable.PY"), "mimeType": Bson("application/octet-stream"),
            "size": Bson(10L), "createdAt": Bson(1000L),
            "directUrl": Bson("https://example.test/uploads/0123456789abcdef0123456789abcdef.py"),
        ]);
        if (i == 0) upload["local"] = Bson(true);
        uploads.insertOne(upload);
    }
    foreach (i, mime; ["image/svg+xml", "video/webm", "application/pdf"]) {
        uploads.insertOne(Bson([
            "_id": Bson(owner ~ format("-media-%d", i)), "userId": Bson(owner), "deleted": Bson(false),
            "filename": Bson("misleading.py"), "originalFilename": Bson("misleading.py"),
            "mimeType": Bson(mime), "size": Bson(100L), "createdAt": Bson(2000L + i),
            "directUrl": Bson("https://example.test/file"),
        ]));
    }
    string largeBody;
    foreach (_; 0 .. 1502) largeBody ~= "猫";
    const sharedId = owner ~ "-00";
    foreach (i, content; ["é\n🐈", largeBody, "third"]) {
        pastes.insertOne(Bson([
            "_id": Bson(i == 0 ? sharedId : owner ~ format("-paste-%d", i)),
            "userId": Bson(owner), "deleted": Bson(false), "name": Bson(i == 0 ? "" : "snippet"),
            "syntax": Bson("html"), "content": Bson(content), "lines": Bson(i == 0 ? 2L : 1L),
            "createdAt": Bson(1000L),
        ]));
    }
    foreach (collection; [uploads, pastes]) {
        // Incomplete decoys would fail projection if either branch forgot its
        // owner/live match; neither may contribute to counts or the page.
        collection.insertOne(Bson([
            "_id": Bson(randomUUID().toString()), "userId": Bson(otherOwner), "deleted": Bson(false),
        ]));
        collection.insertOne(Bson([
            "_id": Bson(randomUUID().toString()), "userId": Bson(owner), "deleted": Bson(true),
        ]));
    }

    const first = uploadLibraryPage(owner);
    assert(first["total"].get!long == 36);
    assert(first["counts"]["all"].get!long == 36);
    assert(first["counts"]["text"].get!long == 33);
    assert(first["counts"]["image"].get!long == 1);
    assert(first["counts"]["video"].get!long == 1);
    assert(first["entries"].length == 25);
    assert(first["entries"][0]["category"].get!string == "document");
    assert(first["counts"]["document"].get!long == 1);
    assert(first["entries"][1]["category"].get!string == "video");
    assert(first["entries"][2]["category"].get!string == "image");
    assert(first["entries"][3]["kind"].get!string == "paste");
    assert(first["entries"][3]["id"].get!string == sharedId);
    assert(first["entries"][3]["name"].get!string == "");
    assert(first["entries"][3]["size"].get!long == 7);
    assert(first["entries"][3]["lines"].get!long == 2);
    assert(first["entries"][3]["syntax"].get!string == "html");
    assert(!first["entries"][3]["local"].get!bool);
    assert(first["entries"][4]["excerpt"].get!string.length == 4500);
    assert(first["entries"][6]["id"].get!string == sharedId);
    assert(first["entries"][6]["kind"].get!string == "upload");
    assert(first["entries"][6]["local"].get!bool);
    assert(!first["entries"][6]["legacyLocal"].get!bool);
    assert(first["entries"][7]["legacyLocal"].get!bool);
    assert(!first["entries"][7]["local"].get!bool);
    assert(first["entries"][6]["url"].get!string ==
        "https://example.test/uploads/0123456789abcdef0123456789abcdef.py");

    const second = uploadLibraryPage(owner, "all", "", 25);
    assert(second["entries"].length == 11);
    foreach (i; 0 .. 11)
        assert(second["entries"][i]["id"].get!string == owner ~ format("-%02d", i + 19));
    const search = uploadLibraryPage(owner, "text", " [MATCH] ");
    assert(search["total"].get!long == 1);
    assert(search["entries"][0]["name"].get!string == "late[match].py");
    assert(search["counts"]["all"].get!long == 36);
    assert(uploadLibraryPage(owner, "video", "[match]")["total"].get!long == 0);
    auto docs = uploadLibraryPage(owner, "document", "misleading");
    assert(docs["total"].get!long == 1 && docs["filteredCounts"]["all"].get!long == 3);
    assert(docs["filteredCounts"]["image"].get!long == 1);
    assert(docs["counts"]["all"].get!long == 36);
    assert(docs["usage"]["liveBytes"].get!long == 10);
    assert(docs["usage"]["byType"]["text"].get!long == 10);
    assert(uploadLibraryPage(owner, "text", "stable.py")["total"].get!long == 30);
    assert(uploadLibraryPage(owner, "all", "", 0, 25, LibraryFilters("folder"))["total"].get!long == 33);
    assert(uploadLibraryPage(owner, "all", "", 0, 25, LibraryFilters("trash"))["total"].get!long == 0);
    const none = uploadLibraryPage(owner, "all", "not-present");
    assert(none["total"].get!long == 0 && none["entries"].length == 0);
    assert(none["counts"]["all"].get!long == 36);
    const empty = uploadLibraryPage(randomUUID().toString());
    assert(empty["total"].get!long == 0 && empty["entries"].length == 0);
    assert(empty["counts"]["all"].get!long == 0);
    foreach (category; libraryCategories)
        assert(empty["counts"][category].get!long == 0);
}

@("Bookmarks join only their source, never project private data or contribute storage bytes")
unittest {
    import ircfiber.testing.isolated_db : connectIsolatedTestMongo;
    import std.uuid : randomUUID;
    const owner = randomUUID().toString();
    if (!connectIsolatedTestMongo("saved files projection", "files_saved_" ~ owner ~ "_test")) return;
    auto db = AppMongoConnection.getDb();
    scope(exit) db.runCommandChecked(Bson(["dropDatabase": Bson(1)]));
    ensureSavedFileIndexes(db);
    const author = randomUUID().toString();
    const source = randomUUID().toString();
    const mark = randomUUID().toString();
    enum name = "0123456789abcdef0123456789abcdef.mp3";
    db["uploads"].insertOne(Bson([
        "_id": Bson(source), "userId": Bson(author), "storageName": Bson(name),
        "deleted": Bson(false), "local": Bson(true), "filename": Bson("private.mp3"),
        "mimeType": Bson("audio/mpeg"), "size": Bson(400L), "downloads": Bson(123L),
        "directUrl": Bson("/uploads/" ~ name), "versions": Bson([
            Bson(["size": Bson(14L), "token": Bson("secret")]), Bson(["size": Bson(30L)]),
        ]),
    ]));
    db["saved_files"].insertOne(Bson([
        "_id": Bson(mark), "userId": Bson(owner), "sourceId": Bson(source), "storageName": Bson(name),
        "filename": Bson(name), "directUrl": Bson("/uploads/" ~ name), "size": Bson(300L),
        "networkId": Bson("chat"), "buffer": Bson("#music"), "sender": Bson("A[1]"),
        "folder": Bson("Team/Audio"), "collections": Bson([Bson("List")]), "favorite": Bson(true),
    ]));
    auto filters = LibraryFilters("saved");
    filters.uploader = "a[1]";
    filters.channel = "#MUSIC";
    auto page = uploadLibraryPage(owner, "audio", "", 0, 25, filters);
    assert(page["total"].get!long == 1 && page["counts"]["audio"].get!long == 1);
    assert(page["folders"].length == 2 && page["folders"][0].get!string == "Team");
    assert(page["collections"][0].get!string == "List");
    auto row = page["entries"][0];
    assert(row["id"].get!string == mark && row["local"].get!bool && row["size"].get!long == 400);
    assert(row["uploaderSource"].get!string == "sender" && row["uploader"].get!string == "A[1]");
    assert(!("downloads" in row) && !("revision" in row));
    foreach (secret; [author, source, "private.mp3", "secret"]) assert(!row.toString().canFind(secret));
    assert(page["usage"]["byType"]["audio"].get!long == 0);
    auto own = uploadLibraryPage(author);
    assert(own["counts"]["all"].get!long == 1 && own["usage"]["liveBytes"].get!long == 400);
    assert(own["usage"]["versionBytes"].get!long == 44 && own["usage"]["byType"]["audio"].get!long == 444);
    db["uploads"].updateOne(Bson(["_id": Bson(source)]), Bson(["$set": Bson([
        "deleted": Bson(true), "trashedAt": Bson(1000L), "purgeAt": Bson(604801000L),
    ])]));
    auto bin = uploadLibraryPage(author, "all", "", 0, 25, LibraryFilters("trash"));
    assert(bin["total"].get!long == 1 && bin["counts"]["all"].get!long == 0);
    assert(bin["usage"]["liveBytes"].get!long == 0 && bin["usage"]["trashBytes"].get!long == 400);
    assert(bin["usage"]["versionBytes"].get!long == 44 && bin["usage"]["byType"]["audio"].get!long == 444);
    assert(!uploadLibraryPage(owner)["entries"][0]["local"].get!bool);
    removeSavedReferences(db, name);
    assert(uploadLibraryPage(owner)["total"].get!long == 0);
}
