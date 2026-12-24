module ircfiber.db.bnc_certificates;

import std.datetime : Clock;
import std.uuid : UUID, parseUUID;
import vibe.data.bson;
import vibe.data.json : Json;
import vibe.core.log;
import ircfiber.db.mongo : AppMongoConnection;
import ircfiber.models.network : NetworkConfig, TLSMode;

/// Outbound client-certificate (ZNC `cert`) sealed credential store.
///
/// One document per owner/network pair, holding at most one active and one
/// staged-pending generation. The sealed envelope carries all private bytes
/// (holder wrapping key authenticated encryption); only the envelope's public
/// half — generation, SHA-256 leaf fingerprint, expiry — ever leaves this
/// module through `certificateStatus`. The raw envelope is exposed solely via
/// `loadActiveSealedCertificate` / `loadPendingSealedCertificate`, which are
/// engine-broker-only: it must never reach Redis, status payloads, META,
/// diagnostics, logs or any client-visible surface.
///
/// Concurrency: every mutation is a single `updateOne` guarded by
/// `{_id, revision}` with a `$inc` bump. A lost compare-and-swap reports
/// `CertConflictException`; the caller must discard its locally minted
/// generation and re-read, never publish it.
enum CERT_COLLECTION = "bnc_certificates";

/// BNC login (inbound `certauth`) bindings live in a parent-owned store.
/// This module only knows its teardown shape: documents keyed by the
/// `owner` user-UUID string field.
enum LOGIN_CERT_COLLECTION = "bnc_login_certificates";

/// Ephemeral broker result keys: `bnc:cert:result:` + requestId (UUID).
/// Values are sanitized `{ok, code?}` JSON only, TTL 30 s.
enum CERT_RESULT_PREFIX = "bnc:cert:result:";
enum CERT_RESULT_TTL_SECONDS = 30;

/// Maximum accepted sealed envelope size (opaque base64, bounds one row).
enum MAX_ENVELOPE_CHARS = 16_384;

/// Builds the ephemeral result key for `requestId`. The caller validates it.
string bncCertificateResultKey(string requestId) pure @safe {
    return CERT_RESULT_PREFIX ~ requestId;
}

/// Canonical client-certificate destination eligibility, shared by site and
/// engine. True only when the configured network has an approved upstream
/// destination that can carry a client identity: a selected server, a TLS
/// mode (never plaintext — presentation happens only inside an authenticated
/// handshake, pin-verified before the certificate by the holder), and no
/// disabled or provisioning-pending state.
///
/// This gates `generate` / `activate` / `rewrap` only. `revoke` and `discard`
/// are unconditional local sealed-store clears: they must succeed even for
/// ineligible networks and without any holder keyring/IPC, issuing or
/// dialing, so a stranded identity can always be destroyed. The broker never
/// starts, wakes or dials a network; selection of the current healthy
/// assigned engine (and never awakening disabled/paused networks) is the
/// caller's routing decision, re-checked via assignment at both ends.
bool certificateDestinationEligible(const ref NetworkConfig cfg) @safe pure nothrow @nogc {
    if (!cfg.hasUpstreamServer() || cfg.tls == TLSMode.disabled || !cfg.verifyServerCertificates
            || cfg.disabled || cfg.servicesProvisioningPending) return false;
    foreach (ref server; cfg.bncAlternateServers)
        if (server.tls == TLSMode.disabled) return false;
    return true;
}

class CertStoreException : Exception {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe {
        super(msg, file, line);
    }
}

/// Revision mismatch or lost CAS: re-read and retry, never publish.
class CertConflictException : CertStoreException {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe {
        super(msg, file, line);
    }
}

/// No store row (or no generation in the requested slot).
class CertMissingException : CertStoreException {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe {
        super(msg, file, line);
    }
}

/// Mongo itself unreachable: fail closed, never treat as unconfigured.
class CertStoreUnavailableException : CertStoreException {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe {
        super(msg, file, line);
    }
}

/// Malformed owner/network/generation/fingerprint/envelope input.
class CertInvalidException : CertStoreException {
    this(string msg, string file = __FILE__, size_t line = __LINE__) @safe {
        super(msg, file, line);
    }
}

/// Public half of one generation. No private bytes.
struct CertIdentity {
    string generation;
    string fingerprint;
    long expiresMs;
}

/// Public status of one owner/network pair. Never carries an envelope.
struct CertificateStatus {
    long revision;
    bool hasActive;
    CertIdentity active;
    bool hasPending;
    CertIdentity pending;

    Json toJson() const {
        auto j = Json.emptyObject;
        j["revision"] = Json(revision);
        if (hasActive) j["active"] = slotJson(active);
        if (hasPending) j["pending"] = slotJson(pending);
        return j;
    }

    private static Json slotJson(CertIdentity slot) {
        auto j = Json.emptyObject;
        j["generation"] = Json(slot.generation);
        j["fingerprint"] = Json(slot.fingerprint);
        j["expiresMs"] = Json(slot.expiresMs);
        return j;
    }
}

/// One sealed slot: public metadata plus the holder-only envelope.
/// Engine-broker-only; never log, publish or return to clients.
struct SealedCertificate {
    bool found;
    long revision;
    string generation;
    string fingerprint;
    long expiresMs;
    string envelope;
}

/// Lowercase 64-hex SHA-256 of the DER leaf, per the holder contract.
bool isCanonicalCertFingerprint(string s) pure @safe nothrow {
    if (s.length != 64) return false;
    foreach (c; s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

/// Opaque generation / owner / network IDs are UUID strings.
bool isCertId(string s) @safe {
    if (s.length != 36) return false;
    try {
        const id = parseUUID(s[]);
        return id != UUID.init && id.toString() == s;
    } catch (Exception) return false;
}

private void enforceIds(string owner, string network) @safe {
    if (!isCertId(owner)) throw new CertInvalidException("invalid owner");
    if (!isCertId(network)) throw new CertInvalidException("invalid network");
}

private void enforceSlot(string generation, string fingerprint, long expiresMs,
        string envelope) @safe {
    if (!isCertId(generation)) throw new CertInvalidException("invalid generation");
    if (!isCanonicalCertFingerprint(fingerprint))
        throw new CertInvalidException("invalid fingerprint");
    if (expiresMs <= 0) throw new CertInvalidException("invalid expiry");
    if (!envelope.length || envelope.length > MAX_ENVELOPE_CHARS)
        throw new CertInvalidException("invalid envelope");
}

private string docId(string owner, string network) pure @safe {
    return owner ~ ":" ~ network;
}

private long nowMs() @trusted {
    return (Clock.currStdTime - 621_355_968_000_000_000L) / 10_000;
}

/// Reads a long stored as int32/int64/double (drivers disagree on width).
private long readLong(const Bson v) @trusted {
    switch (v.type) {
        case Bson.Type.int_:    return cast(long) v.get!int;
        case Bson.Type.long_:   return v.get!long;
        case Bson.Type.double_: return cast(long) v.get!double;
        default:                return 0;
    }
}

private auto requireCollection() @trusted {
    if (!AppMongoConnection.isConnected())
        throw new CertStoreUnavailableException("certificate store unavailable");
    try return AppMongoConnection.getDb()[CERT_COLLECTION];
    catch (CertStoreException e) throw e;
    catch (Exception) throw new CertStoreUnavailableException("certificate store unavailable");
}

private Bson slotBson(string generation, string fingerprint, long expiresMs,
        string envelope) @trusted {
    return Bson([
        "generation":  Bson(generation),
        "fingerprint": Bson(fingerprint),
        "expiresMs":   Bson(expiresMs),
        "envelope":    Bson(envelope),
    ]);
}

/// Decodes one slot's public half. Returns false on a corrupt slot instead
/// of surfacing partial garbage — a malformed row never reads as configured.
private bool slotIdentity(Bson sub, out CertIdentity id) @trusted {
    auto gen = sub.tryIndex("generation").get(Bson.init);
    auto fp = sub.tryIndex("fingerprint").get(Bson.init);
    auto exp = sub.tryIndex("expiresMs").get(Bson.init);
    if (gen.isNull || gen.type != Bson.Type.string) return false;
    if (fp.isNull || fp.type != Bson.Type.string) return false;
    id.generation = gen.get!string;
    id.fingerprint = fp.get!string;
    id.expiresMs = readLong(exp);
    return true;
}

private CertificateStatus statusFromBson(Bson doc) @trusted {
    CertificateStatus st;
    if (doc.isNull || doc.type != Bson.Type.object) return st;
    auto rev = doc.tryIndex("revision").get(Bson.init);
    if (!rev.isNull) st.revision = readLong(rev);
    auto active = doc.tryIndex("active").get(Bson.init);
    if (!active.isNull && active.type == Bson.Type.object
            && slotIdentity(active, st.active)) st.hasActive = true;
    auto pending = doc.tryIndex("pending").get(Bson.init);
    if (!pending.isNull && pending.type == Bson.Type.object
            && slotIdentity(pending, st.pending)) st.hasPending = true;
    return st;
}

private SealedCertificate sealedFromBson(Bson doc, string slot) @trusted {
    SealedCertificate sc;
    if (doc.isNull) return sc;
    auto rev = doc.tryIndex("revision").get(Bson.init);
    if (rev.isNull || readLong(rev) <= 0) throw new CertStoreUnavailableException("invalid credential revision");
    auto field = doc.tryIndex(slot);
    if (field.isNull) return sc;
    auto sub = field.get;
    CertIdentity id;
    if (sub.type != Bson.Type.object || !slotIdentity(sub, id) || !isCertId(id.generation)
            || !isCanonicalCertFingerprint(id.fingerprint) || id.expiresMs <= 0)
        throw new CertStoreUnavailableException("invalid credential metadata");
    auto env = sub.tryIndex("envelope").get(Bson.init);
    if (env.isNull || env.type != Bson.Type.string || !env.get!string.length
            || env.get!string.length > MAX_ENVELOPE_CHARS)
        throw new CertStoreUnavailableException("invalid sealed credential");
    sc.found = true;
    sc.revision = readLong(rev);
    sc.generation = id.generation;
    sc.fingerprint = id.fingerprint;
    sc.expiresMs = id.expiresMs;
    sc.envelope = env.get!string;
    return sc;
}

/// Single guarded mutation. Returns the new revision.
/// Throws `CertMissingException` (no row) or `CertConflictException`.
private long casUpdate(string id, long expectedRevision, Bson match,
        Bson setFields, Bson unsetFields) @trusted {
    auto coll = requireCollection();
    auto selector = Bson(["_id": Bson(id), "revision": Bson(expectedRevision)]);
    if (match.type == Bson.Type.object)
        foreach (k, v; match.byKeyValue) selector[k] = v;
    auto update = Bson.emptyObject;
    if (setFields.type == Bson.Type.object && setFields.length) {
        setFields["updatedAt"] = Bson(nowMs());
        update["$set"] = setFields;
    } else {
        update["$set"] = Bson(["updatedAt": Bson(nowMs())]);
    }
    if (unsetFields.type == Bson.Type.object && unsetFields.length)
        update["$unset"] = unsetFields;
    update["$inc"] = Bson(["revision": Bson(1L)]);
    try {
        if (coll.updateOne(selector, update).matchedCount > 0)
            return expectedRevision + 1;
    }
    catch (CertStoreException e) throw e;
    catch (Exception e) throw new CertStoreUnavailableException("certificate store write failed");
    Bson existing;
    try existing = coll.findOne(Bson(["_id": Bson(id)]));
    catch (Exception e) throw new CertStoreUnavailableException("certificate store read failed");
    if (existing.isNull) throw new CertMissingException("no certificate store");
    throw new CertConflictException("revision conflict");
}

/// Public status for `owner`/`network`. No envelope bytes.
/// Returns `revision == 0` with no slots when no row exists.
/// Throws `CertStoreUnavailableException` when Mongo is unreachable.
Json certificateStatus(string owner, string network) @trusted {
    enforceIds(owner, network);
    auto coll = requireCollection();
    Bson doc;
    try doc = coll.findOne(Bson(["_id": Bson(docId(owner, network))]));
    catch (Exception e) throw new CertStoreUnavailableException("certificate store read failed");
    return statusFromBson(doc).toJson();
}

/// Sealed active slot for the engine broker only. `found == false` when no
/// row or no active generation; throws when the store is unreachable.
SealedCertificate loadActiveSealedCertificate(string owner, string network) @trusted {
    enforceIds(owner, network);
    auto coll = requireCollection();
    Bson doc;
    try doc = coll.findOne(Bson(["_id": Bson(docId(owner, network))]));
    catch (Exception e) throw new CertStoreUnavailableException("certificate store read failed");
    return sealedFromBson(doc, "active");
}

/// Sealed pending slot for the engine broker only. Same contract as active.
SealedCertificate loadPendingSealedCertificate(string owner, string network) @trusted {
    enforceIds(owner, network);
    auto coll = requireCollection();
    Bson doc;
    try doc = coll.findOne(Bson(["_id": Bson(docId(owner, network))]));
    catch (Exception e) throw new CertStoreUnavailableException("certificate store read failed");
    return sealedFromBson(doc, "pending");
}

/// True when a store row exists. Throws when the store is unreachable —
/// callers must fail closed, never treat that as unconfigured.
bool hasCertificateStore(string owner, string network) @trusted {
    enforceIds(owner, network);
    auto coll = requireCollection();
    try return !coll.findOne(Bson(["_id": Bson(docId(owner, network))])).isNull;
    catch (CertStoreException e) throw e;
    catch (Exception e) throw new CertStoreUnavailableException("certificate store read failed");
}

/// Stages a freshly issued identity as pending. First write for a pair uses
/// `expectedRevision == 0` and inserts revision 1. Returns new revision.
long storePendingCertificate(string owner, string network, long expectedRevision,
        string generation, string fingerprint, long expiresMs, string envelope) @trusted {
    enforceIds(owner, network);
    enforceSlot(generation, fingerprint, expiresMs, envelope);
    if (expectedRevision < 0) throw new CertInvalidException("invalid revision");
    auto id = docId(owner, network);
    auto set = Bson(["pending": slotBson(generation, fingerprint, expiresMs, envelope)]);
    try return casUpdate(id, expectedRevision, Bson(["pending": Bson(["$exists": Bson(false)])]), set, Bson.emptyObject);
    catch (CertMissingException e) {
        if (expectedRevision != 0) throw e;
        auto coll = requireCollection();
        auto doc = Bson.emptyObject;
        doc["_id"] = Bson(id);
        doc["owner"] = Bson(owner);
        doc["network"] = Bson(network);
        doc["revision"] = Bson(1L);
        doc["updatedAt"] = Bson(nowMs());
        doc["pending"] = slotBson(generation, fingerprint, expiresMs, envelope);
        try coll.insertOne(doc);
        catch (Exception) throw new CertConflictException("revision conflict");
        return 1;
    }
}

/// Promotes the pending generation to active, clearing pending. The pending
/// slot must hold `generation`. Returns the new revision.
long activateCertificate(string owner, string network, long expectedRevision,
        string generation) @trusted {
    enforceIds(owner, network);
    if (!isCertId(generation)) throw new CertInvalidException("invalid generation");
    auto sealed = loadPendingSealedCertificate(owner, network);
    if (!sealed.found) throw new CertMissingException("no pending generation");
    if (sealed.generation != generation || sealed.expiresMs <= nowMs()) throw new CertInvalidException("stale generation");
    auto set = Bson(["active": slotBson(sealed.generation, sealed.fingerprint,
        sealed.expiresMs, sealed.envelope)]);
    auto unset = Bson(["pending": Bson("")]);
    auto match = Bson(["pending.generation": Bson(generation)]);
    try return casUpdate(docId(owner, network), expectedRevision, match, set, unset);
    catch (CertMissingException e) throw e;
    catch (CertConflictException e) {
        // A lost race keeps the pending slot; a superseded request does
        // not. Re-read once so a stale generation is invalid, not conflict.
        auto current = loadPendingSealedCertificate(owner, network);
        if (!current.found || current.generation != generation)
            throw new CertInvalidException("stale generation");
        throw e;
    }
}

/// Drops the pending generation. The pending slot must hold `generation`.
long discardPendingCertificate(string owner, string network, long expectedRevision,
        string generation) @trusted {
    enforceIds(owner, network);
    if (!isCertId(generation)) throw new CertInvalidException("invalid generation");
    auto unset = Bson(["pending": Bson("")]);
    auto match = Bson(["pending.generation": Bson(generation)]);
    try return casUpdate(docId(owner, network), expectedRevision, match,
            Bson.emptyObject, unset);
    catch (CertMissingException e) throw e;
    catch (CertConflictException e) {
        // Distinguish "no pending slot" (stale/invalid) from a real race:
        // re-read once; a present-but-different pending is a stale request.
        auto sealed = loadPendingSealedCertificate(owner, network);
        if (!sealed.found || sealed.generation != generation)
            throw new CertInvalidException("stale generation");
        throw e;
    }
}

/// Destroys only the active generation; staged replacements are independent.
/// Pure sealed-store clear: wrapping-key loss cannot fail this path.
/// The active slot must hold `generation`.
long revokeCertificate(string owner, string network, long expectedRevision,
        string generation) @trusted {
    enforceIds(owner, network);
    if (!isCertId(generation)) throw new CertInvalidException("invalid generation");
    auto id = docId(owner, network);
    auto match = Bson(["active.generation": Bson(generation)]);
    auto unsetActive = Bson(["active": Bson("")]);
    try return casUpdate(id, expectedRevision, match, Bson.emptyObject, unsetActive);
    catch (CertMissingException e) throw e;
    catch (CertConflictException e) {
        auto active = loadActiveSealedCertificate(owner, network);
        if (active.found && active.generation == generation) throw e;
        throw new CertInvalidException("stale generation");
    }
}

/// Swaps the envelope of the slot holding `generation`, keeping the public
/// metadata identical. `fingerprint`/`expiresMs` must match the stored slot
/// (rewrap rotates only the holder key). Returns the new revision.
long rewrapCertificateEnvelope(string owner, string network, long expectedRevision,
        string generation, string fingerprint, long expiresMs, string newEnvelope) @trusted {
    enforceIds(owner, network);
    enforceSlot(generation, fingerprint, expiresMs, newEnvelope);
    auto stored = loadActiveSealedCertificate(owner, network);
    string slot = "active";
    if (!stored.found || stored.generation != generation) {
        stored = loadPendingSealedCertificate(owner, network);
        slot = "pending";
    }
    if (!stored.found || stored.generation != generation) throw new CertMissingException("no such generation");
    if (stored.fingerprint != fingerprint || stored.expiresMs != expiresMs)
        throw new CertInvalidException("metadata mismatch");
    auto set = Bson([slot ~ ".envelope": Bson(newEnvelope)]);
    auto match = Bson([
        slot ~ ".generation":  Bson(generation),
        slot ~ ".fingerprint": Bson(fingerprint),
        slot ~ ".expiresMs":   Bson(expiresMs),
    ]);
    return casUpdate(docId(owner, network), expectedRevision, match, set, Bson.emptyObject);
}

/// Destroys both generations for one network. Throws when unreachable.
void deleteNetworkCertificates(string networkId) @trusted {
    if (!isCertId(networkId)) throw new CertInvalidException("invalid network");
    auto coll = requireCollection();
    try coll.deleteMany(Bson(["network": Bson(networkId)]));
    catch (CertStoreException e) throw e;
    catch (Exception e) throw new CertStoreUnavailableException("certificate store delete failed");
}

/// Account teardown: destroys every sealed row for `owner` plus the
/// parent-owned BNC login (`certauth`) bindings keyed by the same `owner`
/// user-UUID string field. Throws when unreachable.
void deleteOwnerCertificates(string ownerId) @trusted {
    if (!isCertId(ownerId)) throw new CertInvalidException("invalid owner");
    auto coll = requireCollection();
    try {
        coll.deleteMany(Bson(["owner": Bson(ownerId)]));
        AppMongoConnection.getDb()[LOGIN_CERT_COLLECTION]
            .deleteMany(Bson(["owner": Bson(ownerId)]));
    } catch (CertStoreException e) throw e;
    catch (Exception e) throw new CertStoreUnavailableException("certificate store delete failed");
}

// ─────────────────────────────────────────────────────────────────────────
// Encode/decode unit tests — no Mongo connection.
// ─────────────────────────────────────────────────────────────────────────

@("cert fingerprint validation accepts only lowercase 64-hex")
unittest {
    import std.array : replicate;
    assert(isCanonicalCertFingerprint(replicate("a0", 32)));
    assert(!isCanonicalCertFingerprint(replicate("A0", 32)));
    assert(!isCanonicalCertFingerprint(replicate("a0", 31)));
    assert(!isCanonicalCertFingerprint(replicate("g0", 32)));
    assert(!isCanonicalCertFingerprint(""));
}

@("cert ids accept only UUID strings")
unittest {
    assert(isCertId("550e8400-e29b-41d4-a716-446655440000"));
    assert(!isCertId("not-a-uuid"));
    assert(!isCertId(""));
}

@("certificate result key uses the fixed ephemeral prefix")
unittest {
    assert(bncCertificateResultKey("550e8400-e29b-41d4-a716-446655440000")
        == "bnc:cert:result:550e8400-e29b-41d4-a716-446655440000");
}

@("certificate destination eligibility is a pure config check")
unittest {
    NetworkConfig cfg;
    cfg.host = "irc.example.com";
    cfg.port = 6697;
    cfg.tls = TLSMode.required;
    assert(!certificateDestinationEligible(cfg));
    cfg.verifyServerCertificates = true;
    assert(certificateDestinationEligible(cfg));
    cfg.tls = TLSMode.disabled;
    assert(!certificateDestinationEligible(cfg));
    cfg.tls = TLSMode.starttls;
    assert(certificateDestinationEligible(cfg));
    cfg.disabled = true;
    assert(!certificateDestinationEligible(cfg));
    cfg.disabled = false;
    cfg.servicesProvisioningPending = true;
    assert(!certificateDestinationEligible(cfg));
    cfg.servicesProvisioningPending = false;
    cfg.host = "";
    assert(!certificateDestinationEligible(cfg));
}
