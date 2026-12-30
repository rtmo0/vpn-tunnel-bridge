import BridgeCore
import Foundation
import Network

/// Never contact a third-party test service. The user supplies the destination.
func diagnose(_ tunnel: TunnelStatus, host: String) throws {
    print("Tunnel: \(tunnel.name) (\(tunnel.interface))")
    for warning in tunnel.warnings { print("Warning: \(warning)") }

    func showRoute(_ label: String, _ address: String) throws {
        guard let ip = IPAddress(address) else { return }
        let task = Process(), pipe = Pipe()
        task.executableURL = URL(fileURLWithPath: "/sbin/route")
        task.arguments = ["-n", "get", ip.isIPv6 ? "-inet6" : "-inet", address]
        task.standardOutput = pipe
        try task.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        task.waitUntilExit()
        let device = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .first { $0.hasPrefix("interface:") }?.split(separator: " ").last
        print("\(label) \(address): \(device ?? "no route")")
    }
    if let server = tunnel.server {
        let name = IPAddress(server) != nil ? server : Endpoint(server)?.host ?? server
        if let ip = IPAddress(name) {
            try showRoute("Server", ip.description)
        } else {
            let addresses = Host(name: name).addresses
            if addresses.isEmpty { print("Cannot resolve VPN server \(name)") }
            for address in addresses { try showRoute("Server", address) }
        }
    }
    for server in tunnel.dnsServers { try showRoute("DNS", server) }
    let addresses = Host(name: host).addresses
    guard !addresses.isEmpty else { throw CLIError("System resolver returned no addresses for \(host)") }
    print("Resolved \(host): \(addresses.joined(separator: ", "))")

    let connection = NWConnection(host: NWEndpoint.Host(host), port: 443, using: .tcp)
    let ready = DispatchSemaphore(value: 0)
    connection.stateUpdateHandler = { state in
        switch state {
        case .ready, .failed: ready.signal()
        default: break
        }
    }
    connection.start(queue: DispatchQueue(label: "bridge.diagnose"))
    defer { connection.cancel() }
    guard ready.wait(timeout: .now() + 8) == .success, case .ready = connection.state,
          let path = connection.currentPath else {
        throw CLIError("TCP connection to \(host):443 failed or timed out (\(connection.state))")
    }
    print("TCP 443 connected from \(path.localEndpoint?.debugDescription ?? "unknown address")")
    if case .hostPort(let remote, _) = path.remoteEndpoint {
        try showRoute("Destination", String(describing: remote).components(separatedBy: "%")[0])
    }
}
