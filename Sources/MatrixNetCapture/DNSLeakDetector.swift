import MatrixNetModel

/// Detects DNS leaks from per-packet ground truth: while the system's default
/// route is a tunnel (TUN-mode VPN/proxy), a cleartext port-53 query leaving a
/// *physical* interface bypassed that tunnel and is visible to the local
/// network and ISP. Requires packet capture — only PKTAP reports the egress
/// interface per packet; NStat cannot see routing, so this is deliberately
/// evidence-based rather than heuristic (a fake-IP proxy hijacking DNS keeps
/// the socket's destination unchanged while the packets ride the tunnel, so
/// socket-level guesses would cry wolf for exactly the users who care).
public enum DNSLeakDetector {
    /// One captured packet's leak-relevant facts.
    public struct Observation {
        public let proto: TransportProtocol
        public let destination: Endpoint
        public let direction: TrafficDirection
        public let interfaceName: String?
        /// The tunnel's own resolver traffic must egress directly by design.
        public let isTunnelProcess: Bool

        public init(
            proto: TransportProtocol,
            destination: Endpoint,
            direction: TrafficDirection,
            interfaceName: String?,
            isTunnelProcess: Bool
        ) {
            self.proto = proto
            self.destination = destination
            self.direction = direction
            self.interfaceName = interfaceName
            self.isTunnelProcess = isTunnelProcess
        }
    }

    /// Whether one captured packet is a leaked cleartext DNS query. `systemTunneled`
    /// is the live default-route state (from `ProxyInfo`).
    public static func isLeak(_ observation: Observation, systemTunneled: Bool) -> Bool {
        guard systemTunneled, !observation.isTunnelProcess, observation.direction == .outbound else { return false }
        guard observation.destination.port == 53, observation.proto == .udp || observation.proto == .tcp else {
            return false
        }
        guard observation.destination.address.scope != .loopback else { return false }
        guard let interfaceName = observation.interfaceName,
              NetworkInterfaceClass.isPhysicalEgress(interfaceName) else { return false }
        return true
    }
}
