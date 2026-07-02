import Foundation
import MatrixNetModel
import Testing
@testable import MatrixNetCapture

@Suite("DNSLeakDetector")
struct DNSLeakDetectorTests {
    private func endpoint(_ ip: String, _ port: UInt16) -> Endpoint {
        Endpoint(address: IPAddress(ip) ?? .v4(0), port: port)
    }

    /// The canonical leak: while the system routes through a tunnel, a non-tunnel
    /// process sends cleartext DNS out a physical interface.
    private func isLeak(
        proto: TransportProtocol = .udp,
        destination: Endpoint? = nil,
        direction: TrafficDirection = .outbound,
        interfaceName: String? = "en0",
        systemTunneled: Bool = true,
        isTunnelProcess: Bool = false
    ) -> Bool {
        DNSLeakDetector.isLeak(
            DNSLeakDetector.Observation(
                proto: proto,
                destination: destination ?? endpoint("8.8.8.8", 53),
                direction: direction,
                interfaceName: interfaceName,
                isTunnelProcess: isTunnelProcess
            ),
            systemTunneled: systemTunneled
        )
    }

    @Test("flags cleartext DNS on a physical interface while tunneled")
    func canonicalLeak() {
        #expect(isLeak())
        #expect(isLeak(proto: .tcp))
        // DNS to the LAN router bypassing the tunnel is still a leak: the
        // queries are visible to the local network.
        #expect(isLeak(destination: endpoint("192.168.1.1", 53)))
    }

    @Test("no tunnel, no leak — cleartext DNS is then just cleartext DNS")
    func requiresTunnel() {
        #expect(!isLeak(systemTunneled: false))
    }

    @Test("only cleartext port-53 DNS counts")
    func requiresPlaintextDNS() {
        #expect(!isLeak(destination: endpoint("8.8.8.8", 443)))
        #expect(!isLeak(destination: endpoint("8.8.8.8", 853))) // DoT/DoQ are encrypted
        #expect(!isLeak(destination: endpoint("224.0.0.251", 5353))) // mDNS stays local
    }

    @Test("packets on tunnel or loopback interfaces are not leaks")
    func requiresPhysicalInterface() {
        #expect(!isLeak(interfaceName: "utun4"))
        #expect(!isLeak(interfaceName: "lo0"))
        #expect(!isLeak(interfaceName: nil))
    }

    @Test("only outbound queries are flagged, not responses")
    func requiresOutbound() {
        #expect(!isLeak(direction: .inbound))
        #expect(!isLeak(direction: .unknown))
    }

    @Test("the tunnel's own resolver traffic is by design, not a leak")
    func exemptsTunnelProcess() {
        #expect(!isLeak(isTunnelProcess: true))
    }

    @Test("loopback destinations are local resolvers, not leaks")
    func exemptsLoopbackDestination() {
        #expect(!isLeak(destination: endpoint("127.0.0.1", 53)))
    }
}
