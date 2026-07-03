import Testing
@testable import MatrixNetModel

@Suite("PacketSearch")
struct PacketSearchTests {
    @Test("every whitespace-separated term must match some field")
    func allTermsMustMatch() {
        let fields = ["Safari", "TLS", "TCP 10.0.0.5:52344 → 93.184.216.34:443"]
        #expect(PacketSearch.matches(query: "safari 443", fields: fields))
        #expect(PacketSearch.matches(query: "tls", fields: fields))
        #expect(!PacketSearch.matches(query: "safari 8080", fields: fields))
    }

    @Test("an empty or whitespace-only query matches everything")
    func emptyQueryMatches() {
        #expect(PacketSearch.matches(query: "", fields: ["anything"]))
        #expect(PacketSearch.matches(query: "   ", fields: ["anything"]))
    }

    @Test("a raw IP:port query still matches when the displayed summary shows the domain")
    func rawAddressMatchesAlongsideDomainDisplay() {
        // The DNS-leak banner hands the packet list a raw "IP:port" query; the
        // visible summary may have that IP rewritten to a hostname. Searching
        // both forms keeps the diagnostic hand-off working either way.
        let fields = [
            "chronod", "DNS",
            "UDP 10.0.0.5:5353 → 8.8.8.8:53", // raw summary
            "UDP 10.0.0.5:5353 → dns.google:53" // display summary
        ]
        #expect(PacketSearch.matches(query: "8.8.8.8:53", fields: fields))
        #expect(PacketSearch.matches(query: "dns.google", fields: fields))
    }
}
