import Testing
@testable import MatrixNetModel

@Suite("PacketQuickFilter")
struct PacketQuickFilterTests {
    @Test("all matches every packet")
    func allMatchesEveryPacket() {
        #expect(PacketQuickFilter.all.matches(protocolPath: [], summary: "", processName: "App"))
        #expect(PacketQuickFilter.all.matches(
            protocolPath: ["Ethernet", "IPv4"],
            summary: "plain packet",
            processName: "App"
        ))
    }

    @Test("filters match their protocol family in the protocol path")
    func protocolFamilyMatches() {
        #expect(PacketQuickFilter.dns.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP", "DNS"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.tls.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "TLSv1.3"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.http.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "HTTP/2"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.quic.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP", "QUIC"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.tcp.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.udp.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP"],
            summary: "",
            processName: "App"
        ))
    }

    @Test("protocol matching is case insensitive")
    func protocolMatchingIsCaseInsensitive() {
        #expect(PacketQuickFilter.dns.matches(
            protocolPath: ["ethernet", "ipv4", "udp", "dns"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.tls.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "tlsv1.3"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.http.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "http/2"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.quic.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP", "quic"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.tcp.matches(
            protocolPath: ["ethernet", "ipv4", "tcp"],
            summary: "",
            processName: "App"
        ))
        #expect(PacketQuickFilter.udp.matches(
            protocolPath: ["ethernet", "ipv4", "udp"],
            summary: "",
            processName: "App"
        ))
    }

    @Test("non-matching protocol families are excluded")
    func nonMatchingFamiliesAreExcluded() {
        #expect(!PacketQuickFilter.dns.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "TLS"],
            summary: "",
            processName: "App"
        ))
        #expect(!PacketQuickFilter.tcp.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP", "DNS"],
            summary: "",
            processName: "App"
        ))
        #expect(!PacketQuickFilter.quic.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP", "HTTP/2"],
            summary: "",
            processName: "App"
        ))
    }

    @Test("HTTP and QUIC can match packet summaries")
    func summaryFallbacks() {
        #expect(PacketQuickFilter.http.matches(
            protocolPath: ["Ethernet", "IPv4", "TCP"],
            summary: "GET /index.html HTTP/1.1",
            processName: "Browser"
        ))
        #expect(PacketQuickFilter.quic.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP"],
            summary: "QUIC Initial dcid=abc",
            processName: "Browser"
        ))
        #expect(PacketQuickFilter.quic.matches(
            protocolPath: ["Ethernet", "IPv4", "UDP"],
            summary: "HTTP/3 request stream",
            processName: "Browser"
        ))
    }
}
