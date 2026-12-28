module ircfiber.services.protocol;

import vibe.data.json;
import std.algorithm : canFind;
import std.conv : to;
import std.exception : enforce;
import std.string : strip;
import std.traits : FieldNameTuple;
import std.utf : validate;
import std.uuid : UUID;
import ircfiber.services.config : ServiceId;

/// User-facing operations use the live IRC actor, never administrative RPC.
enum ServiceAction {
    discover,
    channelInfo, channelRegister, channelAccessList, channelAccessSet, channelAccessRemove,
    channelTopicSet, channelTopicLock, channelKeepTopic, channelModeLockList, channelModeLockChange,
    channelAkickList, channelAkickAdd, channelAkickRemove,
    botList, botInfo, botAssign, botUnassign, botAdd, botRemove, botMain, botGreet, botFantasy,
    relayStatus, relayPair, relayApprove, relayDirection, relayPause, relayResume, relayDisconnect,
    accountInfo, accountIdentify, accountRegister, accountConfirm, accountGroups, accountGroup,
    accountRecover, accountPrivacy,
    accountSettings, accountSet, accountConfirmEmail, accountUngroup, accountDrop, accountLogout,
    accountCertList, accountCertDel, accountAjoinList, accountAjoinAdd, accountAjoinDel, accountAlist,
    hostInfo, hostRequest, hostOn, hostOff,
    memoList, memoRead, memoSend, memoDelete,
    memoIgnoreList, memoIgnoreAdd, memoIgnoreRemove, memoSettings, memoLimitSet,
    operStats, akillList, akillView, akillAdd, akillRemove,
    hostWaiting, hostActivate, hostReject, globalQueue, globalSend,
    channelOptionList, channelOptionSet,
    channelEntryMessageList, channelEntryMessageAdd, channelEntryMessageRemove,
    channelSync, channelClone, channelUp, channelDown, channelSeen,
    channelInvite, channelUnbanSelf, channelJoinWithKey,
    botSay, botAct, memoCheck, memoCancel, channelClonePreview, channelJoinAssist,
    channelModerationReview, channelModerationApply, channelModerationList, channelModerationRemove,
    groupInfo, memoSendGroup, memoSendOps, memoOpsInfo,
    channelRecover, channelBanSearch
}

enum ServiceStatus { confirmed, rejected, unconfirmed, unavailable, stale }
/// `service_checked`: a reviewed channel/BotServ operation may be submitted,
/// but the service itself authorizes it at execution; never proven allowed.
enum ServicePermission { allowed, service_checked, denied, unknown, unsupported }
enum AccessProvider { xop, access, flags }
enum LockChange { add, remove, set }
enum PrivacyField { email, status, mask, quit }
/// `unlisted` is NickServ `SET PRIVATE` (`private` is a D keyword).
enum AccountSetOption { display, protect, autoop, keepmodes, unlisted, greet, language, email }
/// Which way a relay copies messages. `in` is a D keyword, so the browser's
/// `in` is converted by `relayDirectionFrom`/`relayDirectionName`.
enum RelayDirection { in_, both }
enum ChannelOption { restricted, secureOps, peace, persist, privateChannel, signKick, guard, pubAcl, verbose, antiflood }
enum ChannelOptionValue { on, off, level, ops, quiet, kickBan, aKill }
/// Anope's omitted scope or ALL replaces the channel. Neither is a wire option.
enum ChannelCloneScope { access, akick, levels }
enum ModerationOperation { ban, mute, kick, rank, unban }
/// `mask` is the explicit list text of a native client, never a guess from a nick.
enum ModerationSubject { account, host, mask }
enum ModerationRank { v, h, o, none }
/// Timed bans and mutes, in seconds. 0 is the explicit Always.
enum uint MODERATION_MIN_DURATION = 60;
enum uint MODERATION_MAX_DURATION = 2_592_000;

struct EmptyParams {}
struct ChannelParams { string channel; }
struct ChannelTargetParams { string channel; string targetNick; }
struct ChannelTextParams { string channel; string text; }
struct ChannelEntryMessageRemoveParams { string channel; uint number; }
struct ChannelOptionParams { string channel; ChannelOption option; ChannelOptionValue value; }
struct ChannelCloneParams { string channel; string targetChannel; ChannelCloneScope section; }
struct ModerationReviewParams {
    string channel;
    ModerationOperation operation;
    string targetNick;
    string mask;
}
struct ModerationMaskParams {
    string channel;
    ModerationOperation operation;
    string targetNick;
    ModerationSubject subject;
    /// The reviewed list text; the engine computes it again.
    string mask;
    uint durationSec;
    string reason;
    /// Explicit acknowledgement of a permanent auto-kick.
    bool kick;
    /// Set only by the gateway from an Atheme-owned review, never by the browser.
    bool nativeAtheme;
}
struct ModerationKickParams { string channel; ModerationOperation operation; string targetNick; string reason; }
struct ModerationRankParams { string channel; ModerationOperation operation; string targetNick; ModerationRank rank; }
struct ModerationModeChangeParams { string channel; ModerationOperation operation; string targetNick; string modeChange; }

bool validModerationModeChange(string change) pure nothrow @safe @nogc {
    return change.length == 2 && (change[0] == '+' || change[0] == '-')
        && (change[1] == 'o' || change[1] == 'h' || change[1] == 'v');
}

/// Only the gateway's existing expiry journal sets gatewayExpiry. Its exact
/// live-mode receipts must not be reinterpreted as native Atheme quiets.
struct ModerationListParams { string channel; string mask; bool gatewayExpiry; }
struct ModerationRemoveParams { string channel; string mask; string setBy; uint setAt; bool gatewayExpiry; }
struct AccountParams { string account; string targetNick; }
struct ChannelRegisterParams { string channel; string description; }
struct AccessParams { string channel; string account; string targetNick; AccessProvider provider; string value; }
struct TopicParams { string channel; string topic; }
struct ChannelToggleParams { string channel; bool enabled; }
struct ModeLockParams { string channel; LockChange change; string modes; }
struct AkickAddParams { string channel; string mask; string reason; }
struct AkickRemoveParams { string channel; string entry; }
struct BotAssignParams { string channel; string bot; }
struct RelayDirectionParams { string channel; RelayDirection direction; }
struct IdentifyParams { string account; string password; }
struct RegisterParams { string password; string email; string account; }
struct ConfirmParams { string code; string account; }
struct GroupParams { string account; string password; }
struct RecoverParams { string nick; string password; }
struct PrivacyParams { PrivacyField field; bool enabled; }
/// `value` may be empty only for greet/language (unset to the network default).
struct AccountSetParams { AccountSetOption option; string value; }
struct EmailCodeParams { string code; }
struct NickParams { string nick; }
/// Atheme 7.2 asks for the password before it drops an account; other services never do.
struct DropParams { string nick; string password; }
struct FingerprintParams { string fingerprint; }
struct AjoinAddParams { string channels; string key; }
struct AjoinDelParams { string channel; }
struct HostRequestParams { string host; }
struct MemoListParams { string channel; }
struct MemoReadParams { string selection; string channel; }
struct MemoSendParams { string recipient; string targetNick; string text; }
struct GroupInfoParams { string group; }
struct GroupMemoParams { string group; string text; }
struct MemoDeleteParams { uint number; string channel; }
struct MemoDeleteAllParams { bool all; string channel; }
struct MemoIgnoreParams { string entry; }
struct MemoLimitParams { uint limit; }
struct AkillViewParams { string entry; }
struct AkillAddParams { string mask; uint expirySeconds; string reason; bool broadMaskConfirmed; }
struct AkillRemoveParams { string entry; }
struct HostActivateParams { string nick; }
struct HostRejectParams { string nick; string reason; }
struct GlobalSendParams { string text; }

/// Nonsecret result pickup identity; safe for worker handoff.
struct ServicesResultRef {
    string requestId;
    ServiceAction action;
    string expectedConnectionEpoch;
}

/// Only this envelope enters the expiring single-use payload store. Never log it.
struct ServicesRequest {
    string requestId;
    ServiceAction action;
    Json params;
    string expectedConnectionEpoch;
    string expectedActorAccount;
    string expectedRevision;

    static ServicesRequest fromJson(Json j) {
        requireObject(j);
        foreach (string key, Json ignored; j)
            enforce(["cmd", "network", "requestId", "action", "params", "expectedConnectionEpoch",
                "expectedActorAccount", "expectedRevision"].canFind(key), "Unknown services request field");
        ServicesRequest request;
        request.requestId = requiredString(j, "requestId");
        requireUUID(request.requestId);
        request.action = requiredString(j, "action").to!ServiceAction;
        request.expectedConnectionEpoch = requiredString(j, "expectedConnectionEpoch");
        requireUUID(request.expectedConnectionEpoch);
        request.expectedActorAccount = requiredString(j, "expectedActorAccount");
        accountIdentifier(request.expectedActorAccount, true);
        request.expectedRevision = optionalString(j, "expectedRevision");
        if (request.expectedRevision.length) {
            enforce(request.expectedRevision.length <= 128, "Invalid services revision");
            token(request.expectedRevision);
        }
        enforce(request.expectedActorAccount.length || permitsUnauthenticated(request.action),
            "This service operation requires an observed account");
        request.params = validateParams(request.action, j["params"]);
        return request;
    }

    Json toJson() const {
        return Json(["requestId": Json(requestId), "action": Json(action.to!string),
            "params": params, "expectedConnectionEpoch": Json(expectedConnectionEpoch),
            "expectedActorAccount": Json(expectedActorAccount), "expectedRevision": Json(expectedRevision)]);
    }
}

/// Replies are ephemeral and delivered only to the originating browser session.
struct ServicesResult {
    string network;
    string requestId;
    string connectionEpoch;
    ServiceAction action;
    ServiceStatus status;
    Json data;
    Json capabilities;
    string revision;
    string reasonCode;
    string[] details;

    Json toJson() const {
        auto result = Json([
            "type": Json("services_result"), "network": Json(network),
            "requestId": Json(requestId), "connectionEpoch": Json(connectionEpoch),
            "action": Json(action.to!string), "status": Json(status.to!string)
        ]);
        if (data.type != Json.Type.undefined) result["data"] = data;
        if (capabilities.type != Json.Type.undefined) result["capabilities"] = capabilities;
        if (revision.length) result["revision"] = Json(revision);
        if (reasonCode.length) result["reasonCode"] = Json(reasonCode);
        if (details.length) result["details"] = serializeToJson(details);
        return result;
    }
}

/// Routing metadata only. No password, memo, account-private INFO or broadcast text.
struct ServicesPayloadReference {
    string requestId;
    string payloadKey;

    Json toJson() const {
        requireUUID(requestId);
        enforce(payloadKey.length && !containsControl(payloadKey), "Invalid services payload reference");
        return Json(["requestId": Json(requestId), "payloadKey": Json(payloadKey)]);
    }

    static ServicesPayloadReference fromJson(Json j, string owner, string network) {
        requireObject(j);
        foreach (string key, Json ignored; j)
            enforce(key == "requestId" || key == "payloadKey", "Invalid services routing field");
        auto request = requiredString(j, "requestId");
        requireUUID(request);
        auto key = requiredString(j, "payloadKey");
        enforce(key == ServicesKeys.payload(owner, network, request), "Invalid services payload scope");
        return ServicesPayloadReference(request, key);
    }
}

/// A manual service-directed `msg`/`raw` line the privacy classifier marked
/// sensitive (IDENTIFY, MemoServ SEND, ...). The gateway stores it in the same
/// single-use expiring payload slot as typed requests and enqueues only a
/// `services_manual` routing reference, so the secret never enters the
/// ordinary command list. The engine keeps manual behavior (no typed result)
/// but refuses it on another connection epoch. Never log it.
struct ServicesManualPayload {
    enum maxTextBytes = 8192;

    string requestId;
    /// `msg` (PRIVMSG target :text) or `raw` (one complete IRC line).
    string command;
    /// Message target; empty for `raw`.
    string target;
    /// Message body, or the whole raw line.
    string text;
    /// Browser labeled-response label for `msg`; optional.
    string label;
    /// Gateway-observed live connection the line was accepted for.
    string expectedConnectionEpoch;

    Json toJson() const {
        validated();
        auto j = Json(["requestId": Json(requestId), "command": Json(command), "text": Json(text),
            "expectedConnectionEpoch": Json(expectedConnectionEpoch)]);
        if (target.length) j["target"] = Json(target);
        if (label.length) j["label"] = Json(label);
        return j;
    }

    static ServicesManualPayload fromJson(Json j) {
        requireObject(j);
        foreach (string key, Json ignored; j)
            enforce(["requestId", "command", "target", "text", "label", "expectedConnectionEpoch"].canFind(key),
                "Unknown manual services field");
        ServicesManualPayload p;
        p.requestId = requiredString(j, "requestId");
        p.command = requiredString(j, "command");
        p.target = optionalString(j, "target");
        p.text = requiredString(j, "text");
        p.label = optionalString(j, "label");
        p.expectedConnectionEpoch = requiredString(j, "expectedConnectionEpoch");
        p.validated();
        return p;
    }

    private void validated() const {
        requireUUID(requestId);
        requireUUID(expectedConnectionEpoch);
        enforce(command == "msg" || command == "raw", "Invalid manual services command");
        validate(text);
        enforce(text.length && text.length <= maxTextBytes, "Invalid manual services text");
        foreach (c; text) enforce(c != '\r' && c != '\n' && c != '\0', "Invalid manual services text");
        if (command == "msg") token(target);
        else enforce(!target.length, "Raw manual services line has no target");
        if (label.length) {
            token(label);
            enforce(label.length <= 64, "Invalid manual services label");
        }
    }
}

/// Request/session scoping is derived by the gateway, never from browser parameters.
struct ServicesKeys {
    enum payloadTTLSeconds = 15;
    enum replyTTLSeconds = 60;
    enum dedupTTLSeconds = 300;
    enum maxActivePerOwner = 8;
    enum maxActivePerConnection = 7;
    enum maxReplyBytes = 256 * 1024;
    enum maxPayloadBytes = 16384;

    static string payload(string owner, string network, string request) {
        return scoped("payload", owner, network, request);
    }
    static string reply(string owner, string network, string request) {
        return scoped("reply", owner, network, request);
    }
    /// The gateway's durable intent for one timed ban, written before dispatch.
    static string moderationIntent(string requestId) {
        requireUUID(requestId);
        return "irc:chanbans:v2:job:" ~ requestId;
    }
    /// The exact list row the engine observed for that intent.
    static string moderationEvidence(string requestId) {
        requireUUID(requestId);
        return "irc:chanbans:v2:observed:" ~ requestId;
    }
    private static string scoped(string kind, string owner, string network, string request) {
        requireUUID(owner); requireUUID(network); requireUUID(request);
        return "irc:services:" ~ kind ~ ":" ~ owner ~ ":" ~ network ~ ":" ~ request;
    }
}

ServiceId serviceFor(ServiceAction action) pure nothrow {
    final switch (action) {
        case ServiceAction.discover: return ServiceId.nickServ;
        case ServiceAction.channelInfo: case ServiceAction.channelRegister:
        case ServiceAction.channelAccessList: case ServiceAction.channelAccessSet:
        case ServiceAction.channelAccessRemove: case ServiceAction.channelTopicSet:
        case ServiceAction.channelTopicLock: case ServiceAction.channelKeepTopic:
        case ServiceAction.channelModeLockList: case ServiceAction.channelModeLockChange:
        case ServiceAction.channelAkickList: case ServiceAction.channelAkickAdd:
        case ServiceAction.channelAkickRemove:
        case ServiceAction.channelOptionList: case ServiceAction.channelOptionSet:
        case ServiceAction.channelEntryMessageList: case ServiceAction.channelEntryMessageAdd:
        case ServiceAction.channelEntryMessageRemove:
        case ServiceAction.channelSync: case ServiceAction.channelRecover: case ServiceAction.channelBanSearch:
        case ServiceAction.channelClone: case ServiceAction.channelClonePreview:
        case ServiceAction.channelUp: case ServiceAction.channelDown: case ServiceAction.channelSeen:
        case ServiceAction.channelInvite: case ServiceAction.channelUnbanSelf:
        case ServiceAction.channelJoinAssist: case ServiceAction.channelJoinWithKey:
        case ServiceAction.channelModerationReview: case ServiceAction.channelModerationApply:
        case ServiceAction.channelModerationList: case ServiceAction.channelModerationRemove:
            return ServiceId.chanServ;
        case ServiceAction.botList: case ServiceAction.botInfo: case ServiceAction.botAssign:
        case ServiceAction.botUnassign: case ServiceAction.botAdd: case ServiceAction.botRemove:
        case ServiceAction.botMain: case ServiceAction.botGreet: case ServiceAction.botFantasy:
        case ServiceAction.botSay: case ServiceAction.botAct:
        case ServiceAction.relayStatus: case ServiceAction.relayPair: case ServiceAction.relayApprove:
        case ServiceAction.relayDirection: case ServiceAction.relayPause: case ServiceAction.relayResume:
        case ServiceAction.relayDisconnect:
            return ServiceId.botServ;
        case ServiceAction.accountInfo: case ServiceAction.accountIdentify: case ServiceAction.accountRegister:
        case ServiceAction.accountConfirm: case ServiceAction.accountGroups: case ServiceAction.accountGroup:
        case ServiceAction.accountRecover: case ServiceAction.accountPrivacy: return ServiceId.nickServ;
        case ServiceAction.accountSettings: case ServiceAction.accountSet: case ServiceAction.accountConfirmEmail:
        case ServiceAction.accountUngroup: case ServiceAction.accountDrop: case ServiceAction.accountLogout:
        case ServiceAction.accountCertList: case ServiceAction.accountCertDel: case ServiceAction.accountAjoinList:
        case ServiceAction.accountAjoinAdd: case ServiceAction.accountAjoinDel: case ServiceAction.accountAlist:
            return ServiceId.nickServ;
        case ServiceAction.hostInfo: case ServiceAction.hostRequest: case ServiceAction.hostOn:
        case ServiceAction.hostOff: case ServiceAction.hostWaiting: case ServiceAction.hostActivate:
        case ServiceAction.hostReject: return ServiceId.hostServ;
        case ServiceAction.groupInfo: return ServiceId.groupServ;
        case ServiceAction.memoList: case ServiceAction.memoRead: case ServiceAction.memoSend:
        case ServiceAction.memoSendGroup: case ServiceAction.memoSendOps: case ServiceAction.memoOpsInfo:
        case ServiceAction.memoDelete: case ServiceAction.memoIgnoreList: case ServiceAction.memoIgnoreAdd:
        case ServiceAction.memoIgnoreRemove: case ServiceAction.memoSettings:
        case ServiceAction.memoLimitSet: case ServiceAction.memoCheck: case ServiceAction.memoCancel:
            return ServiceId.memoServ;
        case ServiceAction.operStats: case ServiceAction.akillList: case ServiceAction.akillView:
        case ServiceAction.akillAdd: case ServiceAction.akillRemove: return ServiceId.operServ;
        case ServiceAction.globalQueue: case ServiceAction.globalSend: return ServiceId.global;
    }
}

bool isMutation(ServiceAction action) pure nothrow {
    switch (action) {
        case ServiceAction.discover: case ServiceAction.channelInfo: case ServiceAction.channelAccessList:
        case ServiceAction.channelModeLockList: case ServiceAction.channelAkickList:
        case ServiceAction.channelOptionList: case ServiceAction.channelEntryMessageList:
        case ServiceAction.channelSeen: case ServiceAction.memoCheck: case ServiceAction.channelClonePreview:
        case ServiceAction.channelBanSearch: case ServiceAction.memoOpsInfo:
        case ServiceAction.channelJoinAssist:
        case ServiceAction.channelModerationReview: case ServiceAction.channelModerationList:
        case ServiceAction.botList: case ServiceAction.botInfo: case ServiceAction.relayStatus:
        case ServiceAction.accountInfo: case ServiceAction.groupInfo:
        case ServiceAction.accountGroups: case ServiceAction.hostInfo: case ServiceAction.memoList:
        case ServiceAction.operStats: case ServiceAction.akillList: case ServiceAction.akillView:
        case ServiceAction.hostWaiting: case ServiceAction.globalQueue: case ServiceAction.memoIgnoreList:
        case ServiceAction.memoSettings: case ServiceAction.accountSettings: case ServiceAction.accountCertList:
        case ServiceAction.accountAjoinList: case ServiceAction.accountAlist: return false;
        default: return true; // READ marks a memo read; it is deliberately a mutation.
    }
}

/// Only the gateway's moderation route and expiry scheduler may submit these:
/// they own the durable intent a browser request would skip.
bool isChannelModeration(ServiceAction action) @safe pure nothrow @nogc {
    switch (action) {
        case ServiceAction.channelModerationReview: case ServiceAction.channelModerationApply:
        case ServiceAction.channelModerationList: case ServiceAction.channelModerationRemove: return true;
        default: return false;
    }
}

bool permitsUnauthenticated(ServiceAction action) pure nothrow {
    // Channel status belongs to the live connection, signed in or not.
    if (isChannelModeration(action)) return true;
    switch (action) {
        case ServiceAction.discover: case ServiceAction.channelInfo: case ServiceAction.accountInfo:
        case ServiceAction.accountIdentify: case ServiceAction.accountRegister: case ServiceAction.accountConfirm:
        case ServiceAction.accountGroup: case ServiceAction.accountRecover: return true;
        default: return false;
    }
}

/// Actions whose command can change this connection's services login: the
/// transport records server-stated login changes into their frames instead
/// of cancelling them. LOGOUT ends the login; DROP of the account's last
/// nick deletes the account and with it the login.
bool isAuthentication(ServiceAction action) pure nothrow {
    return action == ServiceAction.accountIdentify || action == ServiceAction.accountRegister
        || action == ServiceAction.accountConfirm || action == ServiceAction.accountGroup
        || action == ServiceAction.accountRecover || action == ServiceAction.accountLogout
        || action == ServiceAction.accountDrop;
}

/// Services split a command at spaces; reject text they would silently normalize.
bool canonicalServicesSpacing(string text) @safe pure nothrow @nogc {
    if (!text.length) return true;
    if (text[0] == ' ' || text[$ - 1] == ' ') return false;
    foreach (i; 1 .. text.length)
        if (text[i] == ' ' && text[i - 1] == ' ') return false;
    return true;
}

string servicesNativeParamRejection(const ref ServicesRequest request) {
    string key;
    if (request.action == ServiceAction.channelTopicSet) key = "topic";
    else if (request.action == ServiceAction.globalSend || request.action == ServiceAction.channelEntryMessageAdd
            || request.action == ServiceAction.botSay || request.action == ServiceAction.botAct) key = "text";
    else if (request.action == ServiceAction.accountSet && request.params["option"].get!string == "greet")
        key = "value";
    else return "";
    return canonicalServicesSpacing(request.params[key].get!string) ? "" : "noncanonical_spacing";
}

/// Validate exact parameter shapes before any value reaches an IRC builder.
Json validateParams(ServiceAction action, Json j) {
    requireObject(j);
    final switch (action) {
        case ServiceAction.discover: case ServiceAction.botList: case ServiceAction.accountGroups:
        case ServiceAction.hostInfo: case ServiceAction.hostOn: case ServiceAction.hostOff:
        case ServiceAction.operStats: case ServiceAction.akillList:
        case ServiceAction.hostWaiting: case ServiceAction.globalQueue: case ServiceAction.memoIgnoreList:
        case ServiceAction.memoSettings: case ServiceAction.accountSettings: case ServiceAction.accountLogout:
        case ServiceAction.accountCertList: case ServiceAction.accountAjoinList:
        case ServiceAction.accountAlist: return decode!EmptyParams(j);
        case ServiceAction.memoList: return decode!MemoListParams(j, ["channel"]);
        case ServiceAction.channelInfo: case ServiceAction.channelAccessList:
        case ServiceAction.channelModeLockList: case ServiceAction.channelAkickList:
        case ServiceAction.channelOptionList: case ServiceAction.channelEntryMessageList:
        case ServiceAction.channelSync: case ServiceAction.channelUp: case ServiceAction.channelDown:
        case ServiceAction.channelUnbanSelf: case ServiceAction.channelJoinWithKey: case ServiceAction.channelJoinAssist:
        case ServiceAction.channelRecover: case ServiceAction.channelBanSearch: case ServiceAction.memoOpsInfo:
        case ServiceAction.botInfo: case ServiceAction.botUnassign:
        case ServiceAction.relayStatus: case ServiceAction.relayApprove: case ServiceAction.relayPause:
        case ServiceAction.relayResume: case ServiceAction.relayDisconnect: return decode!ChannelParams(j);
        case ServiceAction.accountInfo: {
            auto result = decode!AccountParams(j, ["account", "targetNick"]);
            enforce(result["account"].get!string.length || result["targetNick"].get!string.length,
                "Account information requires an account or live nickname");
            return result;
        }
        case ServiceAction.channelRegister: return decode!ChannelRegisterParams(j, ["description"]);
        case ServiceAction.channelAccessSet: case ServiceAction.channelAccessRemove: {
            auto result = decode!AccessParams(j, ["targetNick", "value"]);
            auto provider = requiredString(result, "provider").to!AccessProvider;
            auto value = requiredString(result, "value");
            if (action == ServiceAction.channelAccessSet) {
                enforce(value.length, "Access value required");
                if (provider == AccessProvider.xop)
                    enforce(["SOP", "AOP", "HOP", "VOP"].canFind(value), "Invalid XOP tier");
                else if (provider == AccessProvider.access) {
                    enforce(value.length <= 6, "Invalid access level");
                    auto level = value.to!int;
                    enforce(level >= -9999 && level <= 10000, "Invalid access level");
                } else {
                    foreach (c; value) enforce((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                        || c == '+' || c == '-', "Invalid access flags");
                }
            } else enforce(!value.length || provider == AccessProvider.xop
                && ["SOP", "AOP", "HOP", "VOP"].canFind(value), "Invalid access removal");
            return result;
        }
        case ServiceAction.channelModerationReview: return moderationReviewParams(j);
        case ServiceAction.channelModerationApply: return moderationApplyParams(j);
        case ServiceAction.channelModerationList:
        case ServiceAction.channelModerationRemove: {
            const removing = action == ServiceAction.channelModerationRemove;
            auto result = removing ? decode!ModerationRemoveParams(j, ["gatewayExpiry"])
                : decode!ModerationListParams(j, ["mask", "gatewayExpiry"]);
            const mask = result["mask"].get!string;
            enforce(mask.length <= 256, "Invalid ban mask");
            if (result["gatewayExpiry"].get!bool) enforce(mask.length, "Missing expiry mask");
            else result.remove("gatewayExpiry");
            if (removing) {
                token(result["setBy"].get!string);
                enforce(result["setAt"].get!uint > 0, "Invalid ban time");
            }
            return result;
        }
        case ServiceAction.channelTopicSet: return decode!TopicParams(j, ["topic"]);
        case ServiceAction.channelOptionSet: {
            auto result = decode!ChannelOptionParams(j);
            const option = result["option"].get!string;
            const value = result["value"].get!string;
            enforce(value == "on" || value == "off"
                || option == "signKick" && value == "level"
                || option == "verbose" && value == "ops"
                || option == "antiflood" && ["quiet", "kickBan", "aKill"].canFind(value),
                "Invalid value for channel option");
            return result;
        }
        case ServiceAction.channelSeen: return decode!ChannelTargetParams(j);
        case ServiceAction.channelInvite: return decode!ChannelTargetParams(j, ["targetNick"]);
        case ServiceAction.channelEntryMessageAdd: case ServiceAction.botSay: case ServiceAction.botAct: {
            auto result = decode!ChannelTextParams(j);
            auto text = result["text"].get!string;
            enforce(text.length <= 300 && !containsControl(text), "Invalid service text");
            return result;
        }
        case ServiceAction.channelEntryMessageRemove: {
            auto result = decode!ChannelEntryMessageRemoveParams(j);
            enforce(result["number"].get!uint > 0, "Invalid entry message number");
            return result;
        }
        case ServiceAction.channelClonePreview: case ServiceAction.channelClone: {
            auto result = decode!ChannelCloneParams(j);
            enforce(result["channel"].get!string != result["targetChannel"].get!string,
                "Select a different channel to copy to");
            return result;
        }
        case ServiceAction.channelTopicLock: case ServiceAction.channelKeepTopic:
        case ServiceAction.botGreet: case ServiceAction.botFantasy: return decode!ChannelToggleParams(j);
        case ServiceAction.channelModeLockChange: return decode!ModeLockParams(j, ["modes"]);
        case ServiceAction.channelAkickAdd: return decode!AkickAddParams(j);
        case ServiceAction.channelAkickRemove: return decode!AkickRemoveParams(j);
        case ServiceAction.botAssign: case ServiceAction.botAdd: case ServiceAction.botRemove:
        case ServiceAction.botMain: return decode!BotAssignParams(j);
        case ServiceAction.relayPair: case ServiceAction.relayDirection: return decode!RelayDirectionParams(j);
        case ServiceAction.accountIdentify: return decode!IdentifyParams(j);
        case ServiceAction.accountRegister: return decode!RegisterParams(j, ["email", "account"]);
        case ServiceAction.accountConfirm: return decode!ConfirmParams(j, ["account"]);
        case ServiceAction.accountGroup: return decode!GroupParams(j, ["password"]);
        case ServiceAction.accountRecover: return decode!RecoverParams(j, ["password"]);
        case ServiceAction.accountPrivacy: return decode!PrivacyParams(j);
        case ServiceAction.accountSet: {
            auto result = decode!AccountSetParams(j, ["value"]);
            validateAccountSetValue(result["option"].get!string.to!AccountSetOption, result["value"].get!string);
            return result;
        }
        case ServiceAction.accountConfirmEmail: return decode!EmailCodeParams(j);
        case ServiceAction.accountUngroup: return decode!NickParams(j);
        case ServiceAction.accountDrop: return decode!DropParams(j, ["password"]);
        case ServiceAction.accountCertDel: {
            auto result = decode!FingerprintParams(j);
            enforce(isFingerprintText(result["fingerprint"].get!string), "Invalid certificate fingerprint");
            return result;
        }
        case ServiceAction.accountAjoinAdd: {
            auto result = decode!AjoinAddParams(j, ["key"]);
            validateAjoinChannels(result["channels"].get!string, result["key"].get!string);
            return result;
        }
        case ServiceAction.accountAjoinDel: return decode!AjoinDelParams(j);
        case ServiceAction.hostRequest: return decode!HostRequestParams(j);
        case ServiceAction.memoRead: {
            auto result = decode!MemoReadParams(j, ["channel"]);
            auto selection = requiredString(result, "selection");
            if (!["LAST", "NEW", "ALL"].canFind(selection)) {
                enforce(selection.length <= 100, "Invalid memo selection");
                foreach (c; selection) enforce(c >= '0' && c <= '9' || c == ',' || c == '-', "Invalid memo selection");
                enforce(selection[0] >= '1' && selection[0] <= '9', "Invalid memo selection");
            }
            return result;
        }
        case ServiceAction.memoSend: return decode!MemoSendParams(j, ["targetNick"]);
        case ServiceAction.groupInfo: return decode!GroupInfoParams(j);
        case ServiceAction.memoSendGroup: return fanoutMemo(decode!GroupMemoParams(j));
        case ServiceAction.memoSendOps: return fanoutMemo(decode!ChannelTextParams(j));
        case ServiceAction.memoCheck: case ServiceAction.memoCancel:
            return decode!AccountParams(j, ["targetNick"]);
        case ServiceAction.memoDelete: {
            if (j["all"].type != Json.Type.undefined) {
                auto everything = decode!MemoDeleteAllParams(j, ["channel"]);
                enforce(everything["all"].get!bool, "Invalid memo selection");
                return everything;
            }
            auto result = decode!MemoDeleteParams(j, ["channel"]);
            enforce(result["number"].get!uint > 0, "Invalid memo number");
            return result;
        }
        case ServiceAction.memoIgnoreAdd: case ServiceAction.memoIgnoreRemove: {
            auto result = decode!MemoIgnoreParams(j);
            enforce(result["entry"].get!string.length <= 128, "Invalid memo ignore entry");
            return result;
        }
        case ServiceAction.memoLimitSet: {
            auto result = decode!MemoLimitParams(j);
            enforce(result["limit"].get!uint <= 32767, "Invalid memo limit");
            return result;
        }
        case ServiceAction.akillView: return decode!AkillViewParams(j);
        case ServiceAction.akillAdd: {
            auto result = decode!AkillAddParams(j);
            enforce(result["expirySeconds"].get!uint >= 60, "AKILL expiry must be at least 60 seconds");
            return result;
        }
        case ServiceAction.akillRemove: return decode!AkillRemoveParams(j);
        case ServiceAction.hostActivate: return decode!HostActivateParams(j);
        case ServiceAction.hostReject: return decode!HostRejectParams(j, ["reason"]);
        case ServiceAction.globalSend: return decode!GlobalSendParams(j);
    }
}

private Json fanoutMemo(Json params) {
    const text = params["text"].get!string;
    enforce(text.strip.length && !containsControl(text), "Invalid memo text");
    return params;
}

private Json moderationReviewParams(Json j) {
    auto result = decode!ModerationReviewParams(j, ["targetNick", "mask"]);
    const operation = result["operation"].get!string.to!ModerationOperation;
    const mask = result["mask"].get!string;
    enforce((result["targetNick"].get!string.length > 0) != (mask.length > 0),
        "Moderation requires exactly one nickname or mask");
    if (mask.length) {
        enforce(mask.length <= 256, "Invalid ban mask");
        if (operation == ModerationOperation.ban) userHostMask(mask);
        else enforce(operation == ModerationOperation.unban, "This moderation requires a live nickname");
    }
    return result;
}

private Json moderationApplyParams(Json j) {
    final switch (requiredString(j, "operation").to!ModerationOperation) {
        case ModerationOperation.ban:
        case ModerationOperation.mute: {
            auto result = decode!ModerationMaskParams(j, ["targetNick", "mask", "reason", "kick", "nativeAtheme"]);
            const mute = result["operation"].get!string == "mute";
            const explicitMask = result["subject"].get!string == "mask";
            const nativeAtheme = result["nativeAtheme"].get!bool;
            if (!nativeAtheme) result.remove("nativeAtheme");
            const mask = result["mask"].get!string;
            const duration = result["durationSec"].get!uint;
            enforce(mask.length <= 256, "Invalid ban mask");
            enforce(explicitMask != (result["targetNick"].get!string.length > 0),
                "Moderation requires exactly one nickname or mask");
            if (explicitMask) {
                enforce(!mute, "This moderation requires a live nickname");
                userHostMask(mask);
            }
            if (nativeAtheme) {
                enforce(!explicitMask, "Native Atheme moderation requires a live nickname");
                enforce(mute ? !duration : duration % 60 == 0, "Invalid native Atheme duration");
            }
            enforce(duration == 0 ? !mute || nativeAtheme
                : duration >= MODERATION_MIN_DURATION && duration <= MODERATION_MAX_DURATION,
                "Invalid moderation duration");
            const reason = result["reason"].get!string;
            moderationReason(reason);
            const autoKick = !mute && !duration && !explicitMask;
            enforce(result["kick"].get!bool == autoKick, "A permanent auto-kick must accept its kick");
            // A native Atheme AKICK can carry a public reason, never a private note.
            enforce(!reason.length || (autoKick || nativeAtheme && !mute)
                && (!nativeAtheme || !reason.canFind('|')), "Invalid reason for this moderation action");
            return result;
        }
        case ModerationOperation.kick: {
            auto result = decode!ModerationKickParams(j, ["reason"]);
            moderationReason(result["reason"].get!string);
            return result;
        }
        case ModerationOperation.rank: {
            if (j["modeChange"].type == Json.Type.undefined) return decode!ModerationRankParams(j);
            auto result = decode!ModerationModeChangeParams(j);
            enforce(validModerationModeChange(result["modeChange"].get!string), "Invalid moderation mode change");
            return result;
        }
        case ModerationOperation.unban: throw new Exception("Remove one listed ban entry instead");
    }
}

private void moderationReason(string reason) {
    enforce(reason.length <= 300 && !containsControl(reason), "Invalid moderation reason");
}

/// `nick!user@host`, wildcards allowed; never an extban.
private void userHostMask(string mask) {
    import std.string : indexOf;
    const bang = mask.indexOf('!');
    const at = mask.indexOf('@');
    enforce(bang > 0 && at > bang + 1 && at + 1 < mask.length && mask[0 .. bang].indexOf(':') < 0,
        "Invalid ban mask");
}

RelayDirection relayDirectionFrom(string wire) {
    enforce(wire == "in" || wire == "both", "Invalid relay direction");
    return wire == "in" ? RelayDirection.in_ : RelayDirection.both;
}

string relayDirectionName(RelayDirection direction) pure nothrow @safe @nogc {
    final switch (direction) {
        case RelayDirection.in_: return "in";
        case RelayDirection.both: return "both";
    }
}

private void validateAccountSetValue(AccountSetOption option, string v) {
    import std.regex : ctRegex, matchFirst;
    import std.algorithm : count;
    import std.string : indexOf;
    enum invalid = "Invalid account setting";
    final switch (option) {
        case AccountSetOption.display: nickIdentifier(v, false); break;
        case AccountSetOption.protect:
            enforce(v == "on" || v == "off" || !matchFirst(v, ctRegex!`^[1-9][0-9]{0,4}s$`).empty, invalid);
            break;
        case AccountSetOption.autoop: case AccountSetOption.keepmodes: case AccountSetOption.unlisted:
            enforce(v == "on" || v == "off", invalid);
            break;
        case AccountSetOption.greet: enforce(v.length <= 300 && !containsControl(v), invalid); break;
        case AccountSetOption.language:
            enforce(!v.length || !matchFirst(v, ctRegex!`^[a-z]{2}_[A-Z]{2}$`).empty, invalid);
            break;
        case AccountSetOption.email: {
            token(v);
            immutable at = v.indexOf('@');
            enforce(v.length <= 254 && v.count('@') == 1 && at > 0 && at + 1 < v.length, invalid);
            break;
        }
    }
}

private bool isFingerprintText(string v) pure nothrow @safe {
    if (v.length < 16 || v.length > 191) return false;
    foreach (c; v)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':'))
            return false;
    return true;
}

private void validateAjoinChannels(string channels, string key) {
    import std.algorithm : splitter;
    import std.ascii : toLower;
    string[] seen;
    foreach (channel; channels.splitter(',')) {
        channelIdentifier(channel);
        auto folded = new char[channel.length];
        foreach (i, char c; channel) folded[i] = toLower(c);
        enforce(!seen.canFind(folded), "Duplicate auto join channel");
        seen ~= folded.idup;
        enforce(seen.length <= 10, "Too many auto join channels");
    }
    enforce(!key.length || seen.length == 1, "A channel key needs exactly one channel");
}

private Json decode(T)(Json j, string[] optional = []) {
    foreach (string key, Json value; j) {
        bool known;
        static foreach (field; FieldNameTuple!T)
            if (key == field) known = true;
        enforce(known, "Unknown service parameter");
    }
    auto result = Json.emptyObject;
    static foreach (field; FieldNameTuple!T) {{
        alias F = typeof(__traits(getMember, T.init, field));
        auto value = j[field];
        static if (is(F == string)) {
            enforce(value.type == Json.Type.string || optional.canFind(field)
                && value.type == Json.Type.undefined, "Invalid service parameter type");
            string text = value.type == Json.Type.string ? value.get!string : "";
            validate(text);
            enforce(!containsLineTerminator(text) && text.length <= 8192, "Invalid service parameter");
            enforce(text.length || optional.canFind(field), "Missing service parameter");
            static if (field == "channel" || field == "targetChannel") {
                if (text.length || !optional.canFind(field)) channelIdentifier(text);
            }
            else static if (field == "account") accountIdentifier(text, optional.canFind(field));
            else static if (field == "group") groupIdentifier(text);
            else static if (field == "targetNick" || field == "nick" || field == "bot")
                nickIdentifier(text, optional.canFind(field));
            else static if (field == "recipient") {
                if (text.length && text[0] == '#') channelIdentifier(text); else accountIdentifier(text);
            } else static if ((is(T == RegisterParams) && field == "password")
                    || (is(T == ConfirmParams) && field == "code")) {
                enforce(text.length <= 512 && !containsControl(text), "Invalid authentication secret");
            } else static if (field == "mask" || field == "entry" || field == "host" || field == "email"
                    || field == "code" || field == "password" || field == "key")
                if (text.length || !optional.canFind(field)) token(text);
            result[field] = Json(text);
        } else static if (is(F == bool)) {
            enforce(value.type == Json.Type.bool_ || optional.canFind(field)
                && value.type == Json.Type.undefined, "Invalid service boolean");
            result[field] = Json(value.type == Json.Type.bool_ && value.get!bool);
        } else static if (is(F == uint)) {
            enforce(value.type == Json.Type.int_ && value.get!long >= 0
                && value.get!long <= uint.max, "Invalid service number");
            result[field] = value;
        } else static if (is(F == RelayDirection)) {
            enforce(value.type == Json.Type.string, "Invalid service enumeration");
            result[field] = Json(relayDirectionName(relayDirectionFrom(value.get!string)));
        } else {
            enforce(value.type == Json.Type.string, "Invalid service enumeration");
            auto parsed = value.get!string.to!F;
            result[field] = Json(parsed.to!string);
        }
    }}
    return result;
}

void requireUUID(string value) {
    enforce(value.length == 36, "Invalid services identifier");
    auto id = UUID(value);
    enforce(id != UUID.init && id.toString() == value, "Invalid services identifier");
}

bool containsControl(string value) @safe pure nothrow {
    foreach (ubyte c; cast(const(ubyte)[]) value)
        if (c < 32 || c == 127) return true;
    return false;
}

bool containsLineTerminator(string value) @safe pure nothrow {
    foreach (c; value) if (c == '\0' || c == '\r' || c == '\n') return true;
    return false;
}

void accountIdentifier(string value, bool allowEmpty = false) {
    if (!value.length && allowEmpty) return;
    token(value);
    enforce(value.length <= 128 && !"#&+!".canFind(value[0]), "Invalid service account");
    foreach (c; value) enforce(!"@!*,?:".canFind(c), "Invalid service account");
}

/// Atheme group names include the leading `!` in their 31-byte limit.
/// Keep groups on typed routes; they are not NickServ accounts.
void groupIdentifier(string value) {
    enforce(value.length >= 2 && value.length <= 31 && value[0] == '!', "Invalid services group");
    accountIdentifier(value[1 .. $]);
}

@("services protocol: group memo targets cannot enter the ordinary account route")
unittest {
    import std.exception : assertThrown;

    auto groupMemo = validateParams(ServiceAction.memoSendGroup, parseJsonString(
        `{"group":"!release-team","text":"Private memo"}`));
    assert(groupMemo["group"].get!string == "!release-team");
    assertThrown(validateParams(ServiceAction.memoSendGroup, parseJsonString(
        `{"group":"release-team","text":"Private memo"}`)));
    assertThrown(validateParams(ServiceAction.memoSendGroup, parseJsonString(
        `{"group":"!team*","text":"Private memo"}`)));
    assertThrown(validateParams(ServiceAction.memoSendGroup, parseJsonString(
        `{"group":"!release-team","text":"Private memo","channel":"#general"}`)));
    assertThrown(validateParams(ServiceAction.memoSend, parseJsonString(
        `{"recipient":"!release-team","text":"Private memo"}`)));
    assertThrown(validateParams(ServiceAction.memoSendOps, parseJsonString(
        `{"channel":"release-team","text":"Private memo"}`)));
    assertThrown(validateParams(ServiceAction.memoSendGroup, parseJsonString(
        `{"group":"!release-team","text":"\u0001ACTION forged\u0001"}`)));
}

@("services protocol: Atheme option variants cannot be applied to a different option")
unittest {
    import std.exception : assertThrown;
    assert(validateParams(ServiceAction.channelOptionSet, parseJsonString(
        `{"channel":"#release","option":"verbose","value":"ops"}`))["value"].get!string == "ops");
    assertThrown(validateParams(ServiceAction.channelOptionSet, parseJsonString(
        `{"channel":"#release","option":"restricted","value":"ops"}`)));
    assertThrown(validateParams(ServiceAction.channelOptionSet, parseJsonString(
        `{"channel":"#release","option":"verbose","value":"kickBan"}`)));
}

void nickIdentifier(string value, bool allowEmpty = false) {
    if (!value.length && allowEmpty) return;
    accountIdentifier(value);
    enforce(!"0123456789-".canFind(value[0]), "Invalid service nickname");
}

void channelIdentifier(string value) {
    token(value);
    enforce(value.length > 1 && value.length <= 200 && "#&+!".canFind(value[0]), "Invalid service channel");
    enforce(!value.canFind(',') && !value.canFind(':'), "Invalid service channel");
}

void token(string value) {
    validate(value);
    enforce(value.length && !containsControl(value) && !value.canFind(' ')
        && value[0] != ':' && value.length <= 512, "Invalid service token");
}

/// Includes CRLF, optional tags and the server-added actor prefix. No splitting.
void enforceServiceWireLimit(string recipient, string body, size_t limit, size_t prefixBytes,
        size_t tagBytes = 0) {
    token(recipient);
    enforce(!containsLineTerminator(body), "Invalid service command");
    enforce(limit >= 64 && limit <= 65536 && prefixBytes <= limit && tagBytes <= limit,
        "Invalid IRC line budget");
    enforce(8 + recipient.length + 2 + body.length + 2 + prefixBytes + tagBytes <= limit,
        "Service command exceeds the IRC byte limit");
}

private void requireObject(Json j) { enforce(j.type == Json.Type.object, "Expected services object"); }
private string requiredString(Json j, string key) {
    enforce(j[key].type == Json.Type.string, "Missing services string");
    return j[key].get!string;
}
private string optionalString(Json j, string key) {
    if (j[key].type == Json.Type.undefined) return "";
    return requiredString(j, key);
}

@("channel menu wire requests cannot send arbitrary settings, clone everything or pass a key") unittest {
    import std.exception : assertThrown;
    auto options = Json(["channel": Json("#fiber"), "option": Json("signKick"), "value": Json("level")]);
    assert(validateParams(ServiceAction.channelOptionSet, options)["value"].get!string == "level");
    options["option"] = Json("persist");
    assertThrown(validateParams(ServiceAction.channelOptionSet, options));
    options["option"] = Json("password");
    options["value"] = Json("on");
    assertThrown(validateParams(ServiceAction.channelOptionSet, options));

    auto copy = Json(["channel": Json("#source"), "targetChannel": Json("#target"), "section": Json("access")]);
    assert(validateParams(ServiceAction.channelClone, copy)["targetChannel"].get!string == "#target");
    assert(!isMutation(ServiceAction.channelClonePreview) && isMutation(ServiceAction.channelClone));
    foreach (section; ["all", "", "access akick"]) {
        copy["section"] = Json(section);
        assertThrown(validateParams(ServiceAction.channelClone, copy));
        assertThrown(validateParams(ServiceAction.channelClonePreview, copy));
    }
    copy["section"] = Json("access");
    copy["targetChannel"] = Json("#source");
    assertThrown(validateParams(ServiceAction.channelClone, copy));
    copy["targetChannel"] = Json("#target,#other");
    assertThrown(validateParams(ServiceAction.channelClone, copy));

    assertThrown(validateParams(ServiceAction.channelJoinWithKey,
        Json(["channel": Json("#fiber"), "key": Json("not-browser-input")])));
    assertThrown(validateParams(ServiceAction.channelUnbanSelf,
        Json(["channel": Json("#fiber"), "targetNick": Json("someone-else")])));
    assertThrown(validateParams(ServiceAction.channelEntryMessageRemove,
        Json(["channel": Json("#fiber"), "number": Json(0)])));
    assertThrown(validateParams(ServiceAction.botAct,
        Json(["channel": Json("#fiber"), "text": Json("\x01ACTION raw\x01")])));
    assertThrown(validateParams(ServiceAction.memoCancel, Json(["account": Json("#fiber")])));

    assert(!isMutation(ServiceAction.memoCheck) && isMutation(ServiceAction.memoCancel));
    assert(!isMutation(ServiceAction.channelEntryMessageList) && !isMutation(ServiceAction.channelJoinAssist)
        && isMutation(ServiceAction.channelJoinWithKey));
    assert(isMutation(ServiceAction.channelInvite) && !permitsUnauthenticated(ServiceAction.channelInvite));
}

@("moderation needs an explicit subject and duration and never broadens a nickname") unittest {
    import std.exception : assertNotThrown, assertThrown;
    import std.uuid : randomUUID;
    Json parse(string text) { return parseJsonString(text); }
    void refused(ServiceAction action, string text) { assertThrown(validateParams(action, parse(text)), text); }
    void accepted(ServiceAction action, string text) { assertNotThrown(validateParams(action, parse(text)), text); }

    alias review = ServiceAction.channelModerationReview;
    accepted(review, `{"channel":"#c","operation":"mute","targetNick":"bob"}`);
    accepted(review, `{"channel":"#c","operation":"ban","mask":"*!*@bad.example"}`);
    accepted(review, `{"channel":"#c","operation":"unban","mask":"mute:account:bob"}`);
    foreach (text; [`{"channel":"#c","operation":"ban"}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","mask":"*!*@x"}`,
            `{"channel":"#c","operation":"ban","mask":"account:bob"}`,
            `{"channel":"#c","operation":"ban","mask":"mute:*!*@x"}`,
            `{"channel":"#c","operation":"kick","mask":"*!*@x"}`,
            `{"channel":"#c","operation":"ban","targetNick":"*!*@x"}`]) refused(review, text);

    alias apply = ServiceAction.channelModerationApply;
    accepted(apply, `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account","durationSec":86400}`);
    accepted(apply, `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"host","durationSec":0,"reason":"spam","kick":true}`);
    accepted(apply, `{"channel":"#c","operation":"ban","subject":"mask","mask":"*!*@x","durationSec":0}`);
    accepted(apply, `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account","durationSec":86400,"nativeAtheme":true,"reason":"spam"}`);
    accepted(apply, `{"channel":"#c","operation":"mute","targetNick":"bob","subject":"account","durationSec":0,"nativeAtheme":true}`);
    accepted(apply, `{"channel":"#c","operation":"kick","targetNick":"bob"}`);
    accepted(apply, `{"channel":"#c","operation":"rank","targetNick":"bob","rank":"none"}`);
    enum rankTarget = `{"channel":"#c","operation":"rank","targetNick":"bob"`;
    foreach (change; ["+o", "-o", "+h", "-h", "+v", "-v"])
        accepted(apply, rankTarget ~ `,"modeChange":"` ~ change ~ `"}`);
    foreach (invalid; [`"+q"`, `"+ov"`, `"v"`, `" +v"`, `"-O"`, `null`, `1`, `true`])
        refused(apply, rankTarget ~ `,"modeChange":` ~ invalid ~ `}`);
    refused(apply, rankTarget ~ `}`);
    refused(apply, rankTarget ~ `,"rank":"none","modeChange":"+v"}`);
    refused(apply, rankTarget ~ `,"rank":"o","modeChange":null}`);
    foreach (text; [
            // Neither a missing duration nor subject may fall back to a default.
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account"}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","durationSec":86400}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"host","durationSec":59}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"host","durationSec":0}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"host","durationSec":60,"kick":true}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"host","durationSec":2592001}`,
            `{"channel":"#c","operation":"mute","targetNick":"bob","subject":"account","durationSec":0}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"mask","mask":"*!*@x","durationSec":60}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account","durationSec":60,"reason":"unseen"}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account","durationSec":86400,"nativeAtheme":true,"reason":"public|note"}`,
            `{"channel":"#c","operation":"ban","targetNick":"bob","subject":"account","durationSec":61,"nativeAtheme":true}`,
            `{"channel":"#c","operation":"mute","targetNick":"bob","subject":"account","durationSec":60,"nativeAtheme":true}`,
            `{"channel":"#c","operation":"rank","targetNick":"bob","rank":"q"}`,
            `{"channel":"#c","operation":"unban","targetNick":"bob"}`,
            `{"channel":"#c","operation":"kick","targetNick":"bob","durationSec":60}`]) refused(apply, text);

    alias list = ServiceAction.channelModerationList;
    alias remove = ServiceAction.channelModerationRemove;
    assert(validateParams(list, parse(`{"channel":"#c"}`))["gatewayExpiry"].type == Json.Type.undefined);
    refused(list, `{"channel":"#c","gatewayExpiry":true}`);
    refused(review, `{"channel":"#c","operation":"unban","mask":"m:*!*@x","gatewayExpiry":true}`);
    accepted(remove, `{"channel":"#c","mask":"account:bob","setBy":"ChanServ!s@s","setAt":1700000000}`);
    accepted(remove, `{"channel":"#c","mask":"m:*!*@x","setBy":"op!u@h","setAt":1700000000,"gatewayExpiry":true}`);
    refused(remove, `{"channel":"#c","mask":"m:*!*@x","setBy":"op!u@h","setAt":1700000000,"gatewayExpiry":"true"}`);
    refused(remove, `{"channel":"#c","mask":"account:bob","setBy":"ChanServ"}`);
    refused(remove, `{"channel":"#c","mask":"account:bob","setBy":"ChanServ","setAt":0}`);

    assert(isMutation(apply) && isMutation(remove) && !isMutation(review)
        && !isMutation(ServiceAction.channelModerationList));
    assert(isChannelModeration(remove) && !isChannelModeration(ServiceAction.channelAkickAdd));
    // A signed-out operator still has live channel status.
    auto wire = Json(["requestId": Json(randomUUID().toString), "action": Json("channelModerationApply"),
        "params": parse(`{"channel":"#c","operation":"kick","targetNick":"bob"}`),
        "expectedConnectionEpoch": Json(randomUUID().toString), "expectedActorAccount": Json("")]);
    assert(ServicesRequest.fromJson(ServicesRequest.fromJson(wire).toJson()).action == apply);
}

@("services reject injected fields and control bytes before dispatch") unittest {
    import std.exception : assertThrown;
    foreach (text; ["hello\r\nOPER root password", "hello\0world"])
        assertThrown(validateParams(ServiceAction.memoSend,
            Json(["recipient": Json("alice"), "text": Json(text)])));
    assertThrown(validateParams(ServiceAction.accountIdentify,
        Json(["account": Json("alice"), "password": Json("secret"), "owner": Json("victim")])));
    assertThrown(validateParams(ServiceAction.channelInfo, Json(["channel": Json("#foo JOIN #bar")])));
    assertThrown(validateParams(ServiceAction.memoDelete, Json(["number": Json(0)])));
    import std.exception : assertNotThrown;
    assertNotThrown(validateParams(ServiceAction.memoDelete, Json(["all": Json(true)])));
    assertThrown(validateParams(ServiceAction.memoDelete, Json(["all": Json(false)])));
    assertThrown(validateParams(ServiceAction.memoDelete, Json(["all": Json(true), "number": Json(1)])));
    assertNotThrown(validateParams(ServiceAction.memoList, Json.emptyObject));
    assertNotThrown(validateParams(ServiceAction.memoList, Json(["channel": Json("#fiber")])));
    assertNotThrown(validateParams(ServiceAction.memoList, Json(["channel": Json("")])));
    assertThrown(validateParams(ServiceAction.memoList, Json(["channel": Json("fiber")])));
    assertNotThrown(validateParams(ServiceAction.memoRead,
        Json(["selection": Json("1"), "channel": Json("#fiber")])));
    assertNotThrown(validateParams(ServiceAction.memoDelete,
        Json(["number": Json(2), "channel": Json("#fiber")])));
    assertNotThrown(validateParams(ServiceAction.memoDelete,
        Json(["all": Json(true), "channel": Json("#fiber")])));
    assertThrown(validateParams(ServiceAction.memoDelete,
        Json(["all": Json(true), "number": Json(1), "channel": Json("#f")])));
    import std.array : replicate;
    assertNotThrown(validateParams(ServiceAction.memoIgnoreAdd, Json(["entry": Json("bob")])));
    assertNotThrown(validateParams(ServiceAction.memoIgnoreAdd, Json(["entry": Json("*!*@spam.example")])));
    assertNotThrown(validateParams(ServiceAction.memoLimitSet, Json(["limit": Json(0)])));
    assertNotThrown(validateParams(ServiceAction.memoLimitSet, Json(["limit": Json(32767)])));
    assertNotThrown(validateParams(ServiceAction.memoIgnoreList, Json.emptyObject));
    assertNotThrown(validateParams(ServiceAction.memoSettings, Json.emptyObject));
    assertThrown(validateParams(ServiceAction.memoIgnoreAdd, Json(["entry": Json("")])));
    assertThrown(validateParams(ServiceAction.memoIgnoreRemove, Json(["entry": Json("a b")])));
    assertThrown(validateParams(ServiceAction.memoIgnoreAdd, Json(["entry": Json("x\r\nQUIT")])));
    assertThrown(validateParams(ServiceAction.memoIgnoreAdd, Json(["entry": Json("a".replicate(129))])));
    assertThrown(validateParams(ServiceAction.memoLimitSet, Json(["limit": Json(32768)])));
    assertThrown(validateParams(ServiceAction.memoLimitSet, Json(["limit": Json(-1)])));
    assertThrown(validateParams(ServiceAction.memoIgnoreList, Json(["x": Json(1)])));
}

@("native ACCESS boundaries exclude reserved founder and disabled levels") unittest {
    import std.exception : assertThrown;
    Json input(string level) {
        return Json(["channel": Json("#c"), "account": Json("alice"),
            "provider": Json("access"), "value": Json(level)]);
    }
    foreach (level; ["-9999", "10000"])
        assert(validateParams(ServiceAction.channelAccessSet, input(level))["value"].get!string == level);
    foreach (level; ["-10000", "10001"])
        assertThrown(validateParams(ServiceAction.channelAccessSet, input(level)));
}

@("only readonly account lookup permits an unresolved live nickname") unittest {
    import std.exception : assertThrown;
    auto result = validateParams(ServiceAction.accountInfo, Json(["targetNick": Json("groupedNick")]));
    assert(result["account"].get!string == "" && result["targetNick"].get!string == "groupedNick");
    assertThrown(validateParams(ServiceAction.accountInfo, Json.emptyObject));
    assertThrown(validateParams(ServiceAction.channelAccessSet, Json(["channel": Json("#c"),
        "account": Json(""), "targetNick": Json("groupedNick"), "provider": Json("xop"), "value": Json("HOP")])));
}

@("services line limit counts UTF8 and transport overhead without splitting") unittest {
    import std.exception : assertThrown;
    import std.array : replicate;
    enforceServiceWireLimit("MemoServ@services.test", "SEND alice " ~ "a".replicate(100), 512, 80);
    assertThrown(enforceServiceWireLimit("MemoServ@services.test", "SEND alice " ~ "a".replicate(400), 512, 80));
    assertThrown(enforceServiceWireLimit("Global@services.test", "GLOBAL " ~ "é".replicate(200), 512, 80));
}

@("memo READ is a mutation and owner scopes cannot collide") unittest {
    import std.uuid : randomUUID;
    assert(isMutation(ServiceAction.memoRead));
    assert(!isMutation(ServiceAction.memoList));
    auto network = randomUUID().toString, request = randomUUID().toString;
    assert(ServicesKeys.payload(randomUUID().toString, network, request)
        != ServicesKeys.payload(randomUUID().toString, network, request));
}

@("manual sensitive payload is strict and cannot smuggle a second line") unittest {
    import std.exception : assertThrown;
    import std.uuid : randomUUID;
    auto p = ServicesManualPayload(randomUUID().toString, "msg", "NickServ", "IDENTIFY alice pw", "",
        randomUUID().toString);
    auto back = ServicesManualPayload.fromJson(p.toJson());
    assert(back == p);
    auto j = p.toJson();
    j["text"] = Json("IDENTIFY pw\r\nPRIVMSG #x :leak");
    assertThrown(ServicesManualPayload.fromJson(j));
    j = p.toJson();
    j["owner"] = Json(randomUUID().toString);
    assertThrown(ServicesManualPayload.fromJson(j));
    assertThrown(ServicesManualPayload(p.requestId, "raw", "NickServ", "x", "", p.expectedConnectionEpoch).toJson());
}

@("registration secrets preserve UTF8 spaces but reject controls and byte overflow") unittest {
    import std.exception : assertThrown;
    import std.array : replicate;
    auto registration = validateParams(ServiceAction.accountRegister, Json(["password": Json(" é pass ")]));
    assert(registration["password"].get!string == " é pass ");
    assert(registration["account"].get!string == "" && registration["email"].get!string == "");
    auto confirmation = validateParams(ServiceAction.accountConfirm, Json(["code": Json(" code with spaces ")]));
    assert(confirmation["code"].get!string == " code with spaces ");
    foreach (secret; ["has\tcontrol", "has\x7fcontrol", "é".replicate(257)])
        assertThrown(validateParams(ServiceAction.accountRegister, Json(["password": Json(secret)])));
    assertThrown(validateParams(ServiceAction.accountConfirm, Json(["code": Json("bad\ncode")])));
    assertThrown(validateParams(ServiceAction.accountIdentify,
        Json(["account": Json("acct"), "password": Json("legacy spaces")])));
    assertThrown(validateParams(ServiceAction.accountRegister,
        Json(["password": Json("valid"), "account": Json("*")])));
}

@("relay parameters keep the browser's direction words and reject anything else") unittest {
    import std.exception : assertThrown;
    import std.uuid : randomUUID;
    auto channel = Json(["channel": Json("#c")]);
    Json directed(string direction) {
        return Json(["channel": Json("#c"), "direction": Json(direction)]);
    }
    foreach (action; [ServiceAction.relayStatus, ServiceAction.relayApprove, ServiceAction.relayPause,
            ServiceAction.relayResume, ServiceAction.relayDisconnect]) {
        assert(validateParams(action, channel) == channel);
        assertThrown(validateParams(action, directed("in")));
        assertThrown(validateParams(action, Json.emptyObject));
    }
    foreach (action; [ServiceAction.relayPair, ServiceAction.relayDirection]) {
        foreach (direction; ["in", "both"])
            assert(validateParams(action, directed(direction)) == directed(direction));
        foreach (direction; ["in_", "out", "IN", ""])
            assertThrown(validateParams(action, directed(direction)));
        assertThrown(validateParams(action, channel));
        auto injected = directed("in");
        injected["room"] = Json("Night Owls");
        assertThrown(validateParams(action, injected));
    }
    foreach (action; [ServiceAction.relayPair, ServiceAction.relayApprove, ServiceAction.relayDirection,
            ServiceAction.relayPause, ServiceAction.relayResume, ServiceAction.relayDisconnect])
        assert(isMutation(action) && serviceFor(action) == ServiceId.botServ);
    assert(!isMutation(ServiceAction.relayStatus) && serviceFor(ServiceAction.relayStatus) == ServiceId.botServ);

    auto wire = Json(["requestId": Json(randomUUID().toString), "action": Json("relayPair"),
        "params": directed("in"), "expectedConnectionEpoch": Json(randomUUID().toString),
        "expectedActorAccount": Json("alice")]);
    auto back = ServicesRequest.fromJson(ServicesRequest.fromJson(wire).toJson());
    assert(back.action == ServiceAction.relayPair && back.params == directed("in"));
    wire["expectedActorAccount"] = Json("");
    assertThrown(ServicesRequest.fromJson(wire));
}

@("account hub parameters are strict before any NickServ line is built") unittest {
    import std.exception : assertThrown, assertNotThrown;
    import std.uuid : randomUUID;
    import std.array : join;
    import std.range : iota;
    import std.algorithm : map;
    auto wire = Json(["requestId": Json(randomUUID().toString), "action": Json("accountSet"),
        "params": Json(["option": Json("protect"), "value": Json("20s")]),
        "expectedConnectionEpoch": Json(randomUUID().toString), "expectedActorAccount": Json("alice")]);
    auto request = ServicesRequest.fromJson(wire);
    assert(request.action == ServiceAction.accountSet);
    assert(request.params["option"].get!string == "protect" && request.params["value"].get!string == "20s");
    auto back = ServicesRequest.fromJson(request.toJson());
    assert(back.params == request.params && back.action == request.action);

    Json set(string option, string value) { return Json(["option": Json(option), "value": Json(value)]); }
    assertThrown(validateParams(ServiceAction.accountSet, set("protect", "QUICK")));
    assertThrown(validateParams(ServiceAction.accountSet, set("protect", "0s")));
    assertThrown(validateParams(ServiceAction.accountSet, set("email", "alice.example.com")));
    assertThrown(validateParams(ServiceAction.accountSet, set("email", "a@b@c")));
    assertThrown(validateParams(ServiceAction.accountSet, set("autoop", "yes")));
    assertThrown(validateParams(ServiceAction.accountSet, set("language", "french")));
    assertNotThrown(validateParams(ServiceAction.accountSet, set("email", "alice@example.com")));
    assertNotThrown(validateParams(ServiceAction.accountSet, set("unlisted", "on")));
    assertNotThrown(validateParams(ServiceAction.accountSet, Json(["option": Json("language")])));
    assertNotThrown(validateParams(ServiceAction.accountSet, set("greet", "")));
    assertNotThrown(validateParams(ServiceAction.accountSet, set("protect", "300s")));

    assertThrown(validateParams(ServiceAction.accountAjoinAdd,
        Json(["channels": Json("#a,#b"), "key": Json("k")])));
    auto eleven = iota(11).map!(i => "#c" ~ i.to!string).join(",");
    assertThrown(validateParams(ServiceAction.accountAjoinAdd, Json(["channels": Json(eleven)])));
    assertThrown(validateParams(ServiceAction.accountAjoinAdd, Json(["channels": Json("#A,#a")])));
    assertNotThrown(validateParams(ServiceAction.accountAjoinAdd, Json(["channels": Json("#a,#b")])));
    assertNotThrown(validateParams(ServiceAction.accountAjoinAdd,
        Json(["channels": Json("#a"), "key": Json("k")])));
    assertThrown(validateParams(ServiceAction.accountCertDel, Json(["fingerprint": Json("zz")])));
    assertNotThrown(validateParams(ServiceAction.accountCertDel,
        Json(["fingerprint": Json("AB:CD:EF:01:23:45:67:89")])));
    assert(!isMutation(ServiceAction.accountCertList));
    assert(isMutation(ServiceAction.accountCertDel));
    assert(serviceFor(ServiceAction.accountAlist) == ServiceId.nickServ);
}
