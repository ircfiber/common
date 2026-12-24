/// Connection budgets count an IRC network, not a server name or port.
module ircfiber.irc.connection_limits;

import ircfiber.netaddr : canonicalHost;
import std.algorithm.searching : canFind, count;
import std.string : indexOf, lastIndexOf, startsWith;

/// Registrable domain approximation for the suffixes used by IRC servers.
/// Literal addresses and single-label names stand alone.
string ircNetworkOf(string host) @safe pure {
    auto h = canonicalHost(host);
    if (h.startsWith("[")) {
        const end = h.indexOf(']');
        if (end > 0) return h[1 .. end];
    }
    if (h.count(':') == 1) h = canonicalHost(h[0 .. h.indexOf(':')]);
    if (!h.length || h.canFind(':') || (h[$ - 1] >= '0' && h[$ - 1] <= '9')) return h;
    const last = h.lastIndexOf('.');
    if (last <= 0) return h;
    auto before = h[0 .. last].lastIndexOf('.');
    if (before <= 0) return h;
    static immutable secondLevel = ["ac", "co", "com", "edu", "gob", "gov", "gv", "ltd", "mil",
        "ne", "net", "nom", "or", "org", "plc", "sch"];
    if (h.length - last == 3 && secondLevel.canFind(h[before + 1 .. last]))
        before = h[0 .. before].lastIndexOf('.');
    return h[before + 1 .. $];
}

/// Without a written exception, stay at Undernet's published three per IPv4
/// (https://www.undernet.org/aup.php), below its four per IPv6 /64. Use the
/// same conservative budget on shared exits and networks without a grant.
enum defaultExitLimit = 3;

/// One budget for a dual-stack direct route and its native IPv6 allocations:
/// neither a second address in the /64 nor a DNS family change adds seats.
string budgetExit(string exit, bool sharedNord = false) @safe pure nothrow {
    // A Nord hostname can rotate or share a public IP with another endpoint.
    // Until there is proof of distinct addresses, count the pool as one.
    if (sharedNord) return "nordvpn";
    return exit.startsWith("ipv6:") ? "direct" : exit;
}

bool singleBouncerLogin(string network) @safe pure nothrow {
    return network == "undernet.org";
}

/// No synthetic logins where bouncer/trust rules apply.
bool protectedNetwork(string network) @safe pure nothrow {
    return singleBouncerLogin(network) || network == "quakenet.org" || network == "dal.net";
}

@("Connection budgets group server aliases, country suffixes, ports and IPv6 prefixes")
unittest {
    assert(ircNetworkOf(" IRC6.Undernet.ORG.:6667 ") == "undernet.org");
    assert(ircNetworkOf("irc.example.co.uk") == "example.co.uk");
    assert(ircNetworkOf("irc.de.net") == "de.net");
    assert(ircNetworkOf("[2001:db8::1]:6697") == "2001:db8::1");
    assert(ircNetworkOf("192.0.2.1") == "192.0.2.1");
    assert(budgetExit("ipv6:2001:db8::1") == budgetExit("ipv6:2001:db8::2"));
    assert(budgetExit("slot:a", true) == budgetExit("slot:b", true));
}
