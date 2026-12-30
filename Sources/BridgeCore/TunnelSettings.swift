import Foundation

/// Per-tunnel overrides chosen in the app, stored next to the config and
/// applied by the helper on top of it. The config file itself is never changed.
public struct TunnelSettings: Codable, Equatable, Sendable {
    public enum Routing: String, Codable, Sendable, CaseIterable {
        /// Use AllowedIPs / pushed routes from the configuration.
        case config
        /// Send all IPv4 and IPv6 traffic through the tunnel.
        case allTraffic
        /// Send only `networks` through the tunnel (split tunnelling).
        case onlyListed
        /// Send everything except `networks` through the tunnel.
        case allExceptListed
    }

    public enum DNSMode: String, Codable, Sendable, CaseIterable {
        /// DNS servers from the configuration (or pushed by an OpenVPN server).
        case config
        /// `dnsServers` below.
        case custom
        /// Leave the system DNS alone.
        case system
    }

    public var routing: Routing = .config
    /// CIDRs (or single addresses) for `.onlyListed` / `.allExceptListed`; with
    /// `.allExceptListed` also domain names, whose sites go direct (see `DirectSites`).
    public var networks: [String] = []
    /// Keep private ranges (10/8, 172.16/12, 192.168/16, link-local) off the tunnel.
    public var excludeLocalNetworks = false

    public var dnsMode: DNSMode = .config
    public var dnsServers: [String] = []
    /// When not empty, the tunnel's DNS answers only these domains (split DNS).
    public var splitDNSDomains: [String] = []

    /// Block all traffic outside the tunnel while it is on, and keep blocking if it
    /// drops unexpectedly, until the user disconnects it. LAN and DHCP stay allowed.
    public var killSwitch = false

    /// Name of an imported routing profile (VLESS, Trojan, Hysteria 2 only):
    /// rule-based proxy / direct / block decisions and DNS made inside Xray.
    public var routingProfile: String?

    /// VLESS, Trojan, Hysteria 2 only: instead of a system-wide VPN, run as a local
    /// SOCKS5/HTTP proxy on 127.0.0.1:`proxyPort`. The app runs it as the user — no helper,
    /// no administrator rights; routing, DNS and kill switch settings do not apply.
    public var proxyPort: Int?
    public static let defaultProxyPort = 10808

    public var isLocalProxy: Bool { proxyPort != nil }

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case routing, networks, excludeLocalNetworks, dnsMode, dnsServers, splitDNSDomains, killSwitch, routingProfile
        case proxyPort
    }

    /// Missing keys fall back to defaults, so settings saved by older versions keep working.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        routing = try c.decodeIfPresent(Routing.self, forKey: .routing) ?? .config
        networks = try c.decodeIfPresent([String].self, forKey: .networks) ?? []
        excludeLocalNetworks = try c.decodeIfPresent(Bool.self, forKey: .excludeLocalNetworks) ?? false
        dnsMode = try c.decodeIfPresent(DNSMode.self, forKey: .dnsMode) ?? .config
        dnsServers = try c.decodeIfPresent([String].self, forKey: .dnsServers) ?? []
        splitDNSDomains = try c.decodeIfPresent([String].self, forKey: .splitDNSDomains) ?? []
        killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? false
        routingProfile = try c.decodeIfPresent(String.self, forKey: .routingProfile)
        proxyPort = try c.decodeIfPresent(Int.self, forKey: .proxyPort)
    }

    public var isDefault: Bool { self == TunnelSettings() }

    public static let localNetworks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]

    /// Throws a readable error for malformed entries.
    public func validate() throws {
        for item in networks where IPNetwork(item) == nil {
            if routing == .allExceptListed {
                guard DirectSites.normalize(item) != nil else {
                    throw ConfigError("“\(item)” is not a network or a domain (use e.g. 10.0.0.0/8, 192.168.1.10 or example.com)")
                }
            } else if DirectSites.normalize(item) != nil {
                throw ConfigError("Domains work only with “All traffic except these networks”; “\(item)” is a domain")
            } else {
                throw ConfigError("“\(item)” is not a network (use e.g. 10.0.0.0/8 or 192.168.1.10)")
            }
        }
        if directDomains.count > DirectSites.maxDomains {
            throw ConfigError("Use at most \(DirectSites.maxDomains) domains")
        }
        if (routing == .onlyListed || routing == .allExceptListed) && networks.isEmpty {
            throw ConfigError("Add at least one network for this routing mode")
        }
        if dnsMode == .custom {
            if dnsServers.isEmpty { throw ConfigError("Add at least one DNS server") }
            for item in dnsServers where IPAddress(item) == nil {
                throw ConfigError("“\(item)” is not an IP address")
            }
        }
        for domain in splitDNSDomains where domain.contains(" ") || domain.isEmpty {
            throw ConfigError("“\(domain)” is not a domain name")
        }
        if let proxyPort, !(1024...65535).contains(proxyPort) {
            throw ConfigError("Use a proxy port between 1024 and 65535")
        }
    }

    package func needsLocalDNSPin(_ address: IPAddress) -> Bool {
        excludeLocalNetworks && dnsMode == .config
            && Self.localNetworks.contains { IPNetwork($0)?.contains(address) == true }
    }

    var parsedNetworks: [IPNetwork] { networks.compactMap(IPNetwork.init) }

    /// Domains in `networks` whose sites go direct (`.allExceptListed` only), normalized.
    public var directDomains: [String] {
        guard routing == .allExceptListed else { return [] }
        var out: [String] = []
        for item in networks where IPNetwork(item) == nil {
            if let domain = DirectSites.normalize(item), !out.contains(domain) { out.append(domain) }
        }
        return out
    }
}

extension TunnelConfig {
    /// Applies routing and DNS overrides.
    ///
    /// - Returns: the adjusted config and networks that must bypass the tunnel
    ///   (routed via the current uplink instead).
    public func applying(_ settings: TunnelSettings) throws -> (config: TunnelConfig, bypass: [IPNetwork]) {
        try settings.validate()
        var config = self
        var bypass: [IPNetwork] = []
        let everything = [IPNetwork("0.0.0.0/0")!, IPNetwork("::/0")!]

        if settings.routing != .config {
            guard config.peers.count == 1 else {
                throw ConfigError("Routing overrides work with single-peer configs; edit AllowedIPs instead")
            }
            switch settings.routing {
            case .config: break
            case .allTraffic: config.peers[0].allowedIPs = everything
            case .onlyListed: config.peers[0].allowedIPs = settings.parsedNetworks
            case .allExceptListed:
                config.peers[0].allowedIPs = everything
                bypass += settings.parsedNetworks
            }
        }
        if settings.excludeLocalNetworks && config.isFullTunnel {
            bypass += TunnelSettings.localNetworks.compactMap(IPNetwork.init)
        }

        switch settings.dnsMode {
        case .config: break
        case .custom: config.dnsServers = settings.dnsServers.compactMap(IPAddress.init)
        case .system:
            config.dnsServers = []
            config.dnsSearchDomains = []
        }
        if !settings.splitDNSDomains.isEmpty && !config.dnsServers.isEmpty {
            config.dnsSearchDomains = settings.splitDNSDomains
            config.dnsOnlyForDomains = true
        }
        return (config, bypass)
    }
}

extension OpenVPNConfig {
    /// Applies routing and DNS overrides as extra OpenVPN directives.
    public func applying(_ settings: TunnelSettings) throws -> OpenVPNConfig {
        try settings.validate()
        var out = self
        func add(_ name: String, _ args: String...) { out.directives.append(Directive(name: name, args: args)) }
        func netmask(_ prefix: Int) -> String {
            let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix)
            return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xFF) }.joined(separator: ".")
        }
        func route(_ net: IPNetwork, viaUplink: Bool) {
            let m = net.masked
            if m.isIPv6 {
                if !viaUplink { add("route-ipv6", m.description) }
            } else if viaUplink {
                add("route", "\(m.address)", netmask(m.prefix), "net_gateway")
            } else {
                add("route", "\(m.address)", netmask(m.prefix))
            }
        }

        switch settings.routing {
        case .config:
            break
        case .allTraffic:
            add("redirect-gateway", "def1", "ipv6")
        case .onlyListed:
            // Ignore the server's routes but keep everything else it pushes (DNS, addresses).
            add("pull-filter", "ignore", "redirect-gateway")
            add("pull-filter", "ignore", "route ")
            add("pull-filter", "ignore", "route-ipv6 ")
            for net in settings.parsedNetworks { route(net, viaUplink: false) }
        case .allExceptListed:
            add("redirect-gateway", "def1")
            for net in settings.parsedNetworks { route(net, viaUplink: true) }
        }
        if settings.excludeLocalNetworks {
            for net in TunnelSettings.localNetworks.compactMap(IPNetwork.init) { route(net, viaUplink: true) }
        }

        // A split-DNS override explicitly asks Bridge to use the VPN's resolver for
        // these domains. Some imported profiles contain a pull-filter that discards
        // the server-pushed DNS. Remove only filters that match OpenVPN's two DNS
        // option forms; otherwise dns-updown never reports a server and Bridge cannot
        // publish the supplemental resolver.
        if settings.dnsMode == .config && !settings.splitDNSDomains.isEmpty {
            let dnsOptions = ["dhcp-option dns", "dns server"]
            out.directives.removeAll { directive in
                guard directive.name == "pull-filter", directive.args.count >= 2,
                      ["ignore", "reject"].contains(directive.args[0].lowercased()) else { return false }
                let pattern = directive.args[1].trimmingCharacters(in: .whitespaces).lowercased()
                return !pattern.isEmpty && dnsOptions.contains { $0.hasPrefix(pattern) }
            }
        }

        switch settings.dnsMode {
        case .config: break
        case .custom, .system:
            add("pull-filter", "ignore", "dhcp-option DNS")
            add("pull-filter", "ignore", "dns server")
            if settings.dnsMode == .custom {
                for server in settings.dnsServers { add("dhcp-option", "DNS", server) }
            }
        }
        if !settings.splitDNSDomains.isEmpty {
            // DOMAIN holds a single value; further domains go in DOMAIN-SEARCH.
            for (i, domain) in settings.splitDNSDomains.enumerated() {
                add("dhcp-option", i == 0 ? "DOMAIN" : "DOMAIN-SEARCH", domain)
            }
            add("setenv", "BRIDGE_DNS_SPLIT", "1")
        }
        return out
    }
}
