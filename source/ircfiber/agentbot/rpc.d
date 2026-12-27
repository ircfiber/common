/// Private AgentBot RPC. Browser headers, redirects and shared HTTP pools never enter this lane.
module ircfiber.agentbot.rpc;

import core.time : seconds;
import std.algorithm : canFind, startsWith;
import std.conv : to;
import std.exception : enforce;
import std.process : environment;
import vibe.core.core : setTimer;
import vibe.core.task : Task;
import vibe.data.json : Json, parseJsonString;
import vibe.http.client : HTTPClient, HTTPClientRequest, HTTPClientResponse, HTTPClientSettings;
import vibe.http.common : HTTPMethod;
import vibe.http.server : HTTPServerSettings;
import vibe.inet.url : URL;
import vibe.stream.operations : readAllUTF8;
import vibe.stream.tls : TLSContext, TLSContextKind, TLSPeerValidationMode, TLSVersion, createTLSContext;

private enum prefix = "IRCFIBER_AGENTBOT_";

private string required(string name) {
    const value = environment.get(prefix ~ name, "");
    enforce(value.length, "Missing AgentBot configuration: " ~ prefix ~ name);
    return value;
}

private void configure(TLSContext ctx, bool server) {
    // The dedicated client trust root issues ONLY the controller's identity. Never
    // use the fleet CA or the public web PKI for client authentication.
    ctx.peerValidationMode = server
        ? TLSPeerValidationMode.requireCert | TLSPeerValidationMode.checkCert | TLSPeerValidationMode.checkTrust
        : TLSPeerValidationMode.trustedCert;
    ctx.useTrustedCertificateFile(required(server ? "CONTROLLER_CA" : "CA"));
    ctx.useCertificateChainFile(required("CERT"));
    ctx.usePrivateKeyFile(required("KEY"));
}

/// A separate HTTP listener without a session store, not a virtual host on the public port.
HTTPServerSettings agentCallbackSettings() {
    const address = environment.get(prefix ~ "BIND", "");
    if (!address.length) return null;
    auto settings = new HTTPServerSettings;
    settings.bindAddresses = [address];
    settings.port = environment.get(prefix ~ "PORT", "9444").to!ushort;
    settings.maxRequestSize = 128 * 1024;
    settings.tlsContext = createTLSContext(TLSContextKind.server, TLSVersion.tls1_2);
    configure(settings.tlsContext, true);
    return settings;
}

/// One unpooled authenticated attempt. A dropped reply is not proof of non-execution.
Json agentRpc(string path, Json body) {
    enforce(path == "/gateway" || path == "/erase" || path == "/irc" || path == "/poll"
        || path == "/receipt" || path == "/human/check" || path == "/human/echo"
        || path == "/notification/check" || path == "/notification/receipt",
        "Unknown AgentBot operation");
    const base = required("URL");
    auto url = URL.parse(base);
    enforce(url.schema == "https" && url.host.length && url.port && !url.username.length && !url.password.length
        && (!url.pathString.length || url.pathString == "/") && !base.canFind('@') && !base.canFind('?')
        && !base.canFind('#'), "Invalid AgentBot controller URL");
    auto client = new HTTPClient;
    scope(exit) client.disconnect();
    auto settings = new HTTPClientSettings;
    settings.connectTimeout = 3.seconds;
    settings.readTimeout = 10.seconds;
    // vibe-http defaults to no certificate verification. The nothrow setup callback
    // runs synchronously in connect(), before any socket is opened by request().
    bool configured;
    settings.tlsContextSetup = (TLSContext ctx) @trusted nothrow {
        try {
            configure(ctx, false);
            configured = true;
        } catch (Exception) { configured = false; }
    };
    client.connect(url.host, url.port, true, settings);
    enforce(configured, "AgentBot TLS setup failed");
    const payload = body.toString();
    auto task = Task.getThis();
    auto timer = setTimer(15.seconds, { task.interrupt(); });
    scope(exit) timer.stop();
    Json reply;
    client.request((scope HTTPClientRequest req) {
        req.method = HTTPMethod.POST;
        req.requestURI = path;
        req.headers["Host"] = url.port == 443 ? url.host : url.host ~ ":" ~ url.port.to!string;
        req.headers["Connection"] = "close";
        req.headers["Content-Type"] = "application/json";
        req.headers["Accept-Encoding"] = "identity";
        req.headers["Content-Length"] = payload.length.to!string;
        req.bodyWriter.write(cast(const(ubyte)[]) payload);
    }, (scope HTTPClientResponse res) {
        enforce(res.statusCode >= 200 && res.statusCode < 300, "AgentBot request rejected");
        reply = parseJsonString(res.bodyReader.readAllUTF8(false, path.startsWith("/human/") ? 4096 : 8 * 1024 * 1024));
    });
    return reply;
}
