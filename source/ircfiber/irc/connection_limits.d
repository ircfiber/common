/// Connection budgets count an IRC network, not a server name or port.
module ircfiber.irc.connection_limits;

import ircfiber.netaddr : canonicalHost;
import std.algorithm.searching : canFind, count;
import std.string : indexOf, lastIndexOf, startsWith;

/// Registrable domain approximation for the suffixes used by IRC servers.
/// Literal addresses and single-label names stand alone.
string ircNetworkOf(string host) @safe pure {
    auto h = canonicalHost(host);
    // Name lookups end at a NUL: what follows does not say whose server it is.
    if (h.canFind('\0')) return h;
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

/// A native IPv6 allocation shares the direct route's budget: another address
/// in the same /64 adds no seats.
string budgetExit(string exit, bool sharedNord = false) @safe pure nothrow {
    // A Nord hostname can rotate or share a public IP with another endpoint.
    // Until there is proof of distinct addresses, count the pool as one.
    if (sharedNord) return "nordvpn";
    return exit.startsWith("ipv6:") ? "direct" : exit;
}

/// Where a network's IPv6 servers are listed, for the networks dialed by server
/// address so that an exit's IPv4 and IPv6 places are used separately. "" for
/// every other network: dial the name.
string ipv6ServerName(string network) @safe pure nothrow @nogc {
    switch (network) {
        // The names people pick on Undernet have no IPv6 address of their own.
        case "undernet.org": return "irc6.undernet.org";
        case "dal.net": return "ipv6.dal.net";
        default: return "";
    }
}

/// One address of an exit, as budgets and bans name it: "fi-hel/ipv6".
string exitAddress(string exit, string family) @safe pure nothrow {
    return family.length ? exit ~ "/" ~ family : exit;
}

/// Can connections on both have the same address? One without a family was
/// dialed by name and may use either address of its exit, so it counts on both.
/// The admission scripts carry their own copy of this rule.
bool sameAddress(string a, string b) @safe pure nothrow @nogc {
    return a == b || a == exitOf(b) || b == exitOf(a);
}

private string exitOf(string address) @safe pure nothrow @nogc {
    if (address.length < 5) return address;
    const family = address[$ - 5 .. $];
    return family == "/ipv4" || family == "/ipv6" ? address[0 .. $ - 5] : address;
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
    assert(ircNetworkOf("irc.example.org\0.undernet.org") != "undernet.org");
    assert(budgetExit("ipv6:2001:db8::1") == budgetExit("ipv6:2001:db8::2"));
    assert(budgetExit("slot:a", true) == budgetExit("slot:b", true));
}

@("An exit's two addresses count apart, a connection dialed by name on both")
unittest {
    const v4 = exitAddress("fi-hel", "ipv4"), v6 = exitAddress("fi-hel", "ipv6");
    assert(exitAddress("fi-hel", "") == "fi-hel" && budgetExit(v6) == v6);
    assert(sameAddress(v4, v4) && !sameAddress(v4, v6));
    foreach (address; [v4, v6]) assert(sameAddress(address, "fi-hel") && sameAddress("fi-hel", address));
    assert(!sameAddress(v6, exitAddress("de-ber", "ipv6")) && !sameAddress(v6, "de-ber"));
    assert(!sameAddress("a", "b") && sameAddress("nordvpn", "nordvpn"));
    foreach (host; ["us.undernet.org", "IRC6.Undernet.org"])
        assert(ipv6ServerName(ircNetworkOf(host)) == "irc6.undernet.org");
    assert(ipv6ServerName(ircNetworkOf("irc.dal.net")).length && !ipv6ServerName("libera.chat").length);
}
