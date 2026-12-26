module ircfiber.db.history_page;

import std.algorithm.mutation : reverse;
import std.conv : to;
import vibe.data.json : Json;

/// Exact references follow Mongo's (t, eid, _id) order, never opaque msgid order.
/// A non-exact zero timestamp is unbounded.
struct HistoryBoundary {
    long timestampMs;
    long eid;
    string storageId;
    string msgid;
    bool exact;
    bool hasEid;
}

int compareHistoryBoundaries(const ref HistoryBoundary a, const ref HistoryBoundary b) {
    if (a.timestampMs != b.timestampMs) return a.timestampMs < b.timestampMs ? -1 : 1;
    if (!a.exact || !b.exact) return 0;
    if (a.hasEid != b.hasEid) return a.hasEid ? 1 : -1;
    if (a.hasEid && a.eid != b.eid) return a.eid < b.eid ? -1 : 1;
    import std.string : cmp;
    return cmp(a.storageId, b.storageId);
}

/// Rows at one time with one eid are copies of one message (another engine
/// scope, a renamed buffer), whatever their row ids.
bool sameHistoryEvent(const ref HistoryBoundary a, const ref HistoryBoundary b) @safe pure nothrow @nogc {
    return a.timestampMs == b.timestampMs && a.hasEid && b.hasEid && a.eid == b.eid;
}

/// Strictly past `edge` in the requested direction. An exact edge without a row
/// id stands for every row at its (t, eid).
bool historyRowBeyond(const ref HistoryBoundary row, const ref HistoryBoundary edge, bool newer) {
    if (edge.exact && !edge.storageId.length && row.timestampMs == edge.timestampMs
            && row.hasEid == edge.hasEid && row.eid == edge.eid) return false;
    const order = compareHistoryBoundaries(row, edge);
    return newer ? order > 0 : order < 0;
}

/// The archive `_id` of a row. Hot rows derive the same id: it is the last
/// tie-breaker of the order both tiers share.
string historyRowId(string serverId, string networkId, string channel, long timestampMs,
        long eid, string msgid) @safe pure {
    return serverId ~ ":" ~ networkId ~ ":" ~ channel ~ ":"
        ~ (eid > 0 ? eid.to!string : (msgid.length > 0 ? msgid : timestampMs.to!string));
}

/// `<t>:<eid>:<rowId>`; empty for a boundary that names no row.
string encodeHistoryCursor(const ref HistoryBoundary boundary) @safe pure {
    if (!boundary.exact) return "";
    return boundary.timestampMs.to!string ~ ":" ~ (boundary.hasEid ? boundary.eid.to!string : "")
        ~ ":" ~ boundary.storageId;
}

bool parseHistoryCursor(string cursor, out HistoryBoundary boundary) @safe pure {
    import std.string : indexOf;
    import std.utf : validate;
    static bool positive(string text, out long value) {
        if (!text.length || text[0] == '0') return false;
        foreach (char c; text) if (c < '0' || c > '9') return false;
        try value = text.to!long;
        catch (Exception) return false;
        return true;
    }
    try validate(cursor);
    catch (Exception) return false;
    const first = cursor.indexOf(':');
    if (first < 0) return false;
    const rest = cursor[first + 1 .. $];
    const second = rest.indexOf(':');
    if (second < 0) return false;
    HistoryBoundary parsed;
    if (!positive(cursor[0 .. first], parsed.timestampMs)) return false;
    parsed.hasEid = second > 0;
    if (parsed.hasEid && !positive(rest[0 .. second], parsed.eid)) return false;
    parsed.storageId = rest[second + 1 .. $];
    if (!parsed.hasEid && !parsed.storageId.length) return false;
    parsed.exact = true;
    boundary = parsed;
    return true;
}

/// One scanned row. A dropped row is not shown but still moves the boundary.
struct HistoryRow {
    HistoryBoundary at;
    Json payload;
    bool dropped;
}

/// Rows of one storage tier, nearest to the boundary first. `more` means the
/// read stopped early, so nothing past its last row is known.
struct HistoryTierPage {
    HistoryRow[] rows;
    bool more;
}

struct HistoryPage {
    /// Oldest first, whatever the direction.
    Json[] messages;
    /// Oldest and newest scanned row, or the request boundary if none was.
    HistoryBoundary start, end;
    bool scanned;
    bool more;
}

private struct HistoryIdentities {
    private bool[long] eids;
    private bool[string] msgids, rowIds;

    void add(const ref HistoryBoundary row) {
        if (row.hasEid) eids[row.eid] = true;
        if (row.msgid.length) msgids[row.msgid] = true;
        rowIds[row.storageId] = true;
    }

    bool has(const ref HistoryBoundary row) const {
        return (row.hasEid && row.eid in eids) || (row.msgid.length && row.msgid in msgids)
            || row.storageId in rowIds;
    }
}

/// Up to `count` unique rows from both tiers. Stops at the end of a truncated
/// tier: the other tier's next row may lie beyond rows that were not read.
HistoryPage mergeHistoryTiers(HistoryTierPage hot, HistoryTierPage archive, size_t count, bool newer) {
    HistoryIdentities hotCopies, taken;
    foreach (ref row; hot.rows) hotCopies.add(row.at);
    HistoryPage page;
    HistoryBoundary last;
    size_t h, a;
    while (true) {
        const hotLeft = h < hot.rows.length, archiveLeft = a < archive.rows.length;
        if (!hotLeft && !archiveLeft) break;
        // A hot read never splits a time, so archive copies of its last event
        // are still within what was read.
        if (!hotLeft && hot.more && !(page.scanned && sameHistoryEvent(archive.rows[a].at, last))) break;
        if (!archiveLeft && archive.more) break;
        bool fromHot = hotLeft;
        if (hotLeft && archiveLeft) {
            // Take the hot copy of an event before its archive copies, whatever
            // their row ids: a page that ends here must include the hot one.
            const order = sameHistoryEvent(hot.rows[h].at, archive.rows[a].at) ? 0
                : compareHistoryBoundaries(hot.rows[h].at, archive.rows[a].at);
            fromHot = newer ? order <= 0 : order >= 0;
        }
        auto row = fromHot ? hot.rows[h] : archive.rows[a];
        const duplicate = taken.has(row.at) || (!fromHot && hotCopies.has(row.at));
        // Copies right behind a full page belong to it; the next request has
        // no memory of what this one returned.
        if (!duplicate && page.messages.length == count) break;
        if (fromHot) h++; else a++;
        // Copies of one event are not visited in row id order.
        if (!page.scanned || compareHistoryBoundaries(row.at, page.start) < 0) page.start = row.at;
        if (!page.scanned || compareHistoryBoundaries(row.at, page.end) > 0) page.end = row.at;
        page.scanned = true;
        last = row.at;
        if (duplicate || row.dropped) continue;
        taken.add(row.at);
        page.messages ~= row.payload;
    }
    page.more = h < hot.rows.length || a < archive.rows.length || hot.more || archive.more;
    if (!newer) page.messages.reverse;
    return page;
}

alias HistoryTierReader = HistoryTierPage delegate(HistoryBoundary edge, size_t limit);

/// Rows read past `count`, so copies that sort next to the last row are seen.
private enum HISTORY_PAGE_LOOKAHEAD = 8;
private enum HISTORY_PAGE_SCANS = 4;

/// Merge both tiers from `from`, exclusive. A stretch with nothing to show is
/// skipped within a bounded number of scans; the caller resumes past the rest.
HistoryPage readHistoryPage(HistoryBoundary from, bool newer, size_t count,
        scope HistoryTierReader hot, scope HistoryTierReader archive) {
    HistoryPage result;
    result.start = result.end = from;
    auto edge = from;
    foreach (scan; 0 .. HISTORY_PAGE_SCANS) {
        // Redis first: a row archived in between is then a duplicate, not a gap.
        auto hotPage = hot(edge, count + HISTORY_PAGE_LOOKAHEAD);
        auto page = mergeHistoryTiers(hotPage, archive(edge, count + HISTORY_PAGE_LOOKAHEAD), count, newer);
        result.more = page.more;
        if (!page.scanned) break;
        if (!result.scanned || !newer) result.start = page.start;
        if (!result.scanned || newer) result.end = page.end;
        result.scanned = true;
        result.messages = page.messages;
        if (page.messages.length || !page.more) break;
        edge = newer ? page.end : page.start;
    }
    return result;
}
