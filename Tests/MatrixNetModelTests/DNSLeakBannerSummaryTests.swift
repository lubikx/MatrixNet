import Foundation
import Testing
@testable import MatrixNetModel

@Suite("DNSLeakBannerSummary")
struct DNSLeakBannerSummaryTests {
    @Test("summary exposes the newest leak evidence and affected count")
    func newestLeakEvidence() throws {
        let older = DNSLeakEvidence(
            app: "Safari",
            destination: "8.8.8.8:53",
            interfaceName: "en0",
            lastSeen: Date(timeIntervalSince1970: 10)
        )
        let newer = DNSLeakEvidence(
            app: "com.example.LeakyApp",
            destination: "1.1.1.1:53",
            interfaceName: "en1",
            lastSeen: Date(timeIntervalSince1970: 20)
        )

        let summary = try #require(DNSLeakBannerSummary.build(from: [older, newer]))

        #expect(summary.primary == newer)
        #expect(summary.extraCount == 1)
        #expect(summary.affectedApps == ["Safari", "com.example.LeakyApp"])
        #expect(summary.packetSearchQuery == "1.1.1.1:53")
    }

    @Test("empty leak list has no banner summary")
    func empty() {
        #expect(DNSLeakBannerSummary.build(from: []) == nil)
    }
}
