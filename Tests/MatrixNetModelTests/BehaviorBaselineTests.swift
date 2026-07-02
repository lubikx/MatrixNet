import Foundation
import Testing
@testable import MatrixNetModel

@Suite("AppBehaviorProfile")
struct AppBehaviorProfileTests {
    @Test("records observations and reports membership")
    func recording() {
        var profile = AppBehaviorProfile(app: "curl", firstSeen: Date(timeIntervalSince1970: 0))
        profile.record(asn: 13335, port: 443)
        profile.record(asn: 15169, port: 443)
        #expect(profile.knows(asn: 13335))
        #expect(profile.knows(asn: 15169))
        #expect(!profile.knows(asn: 32934))
        #expect(profile.knows(port: 443))
        #expect(!profile.knows(port: 4444))
    }

    @Test("round-trips through JSON")
    func codable() throws {
        var profile = AppBehaviorProfile(app: "app", firstSeen: Date(timeIntervalSince1970: 100))
        profile.record(asn: 7, port: 80)
        let decoded = try JSONDecoder().decode(
            AppBehaviorProfile.self, from: JSONEncoder().encode(profile)
        )
        #expect(decoded == profile)
    }
}

@Suite("AnomalyScorer")
struct AnomalyScorerTests {
    private let learningWindow: TimeInterval = 900

    @Test("no profile yet means learning — never an anomaly")
    func learningWhenNew() {
        let anomalies = AnomalyScorer.evaluate(
            asn: 13335,
            port: 443,
            profile: nil,
            now: Date(timeIntervalSince1970: 0),
            learningWindow: learningWindow
        )
        #expect(anomalies.isEmpty)
    }

    @Test("within the learning window, novel dimensions are not anomalies")
    func withinLearningWindow() {
        let profile = AppBehaviorProfile(app: "a", firstSeen: Date(timeIntervalSince1970: 0))
        let anomalies = AnomalyScorer.evaluate(
            asn: 13335,
            port: 4444,
            profile: profile,
            now: Date(timeIntervalSince1970: 300), // 5 min < 15 min window
            learningWindow: learningWindow
        )
        #expect(anomalies.isEmpty)
    }

    @Test("after learning, a never-seen ASN and port are flagged")
    func flagsNovelAfterLearning() {
        var profile = AppBehaviorProfile(app: "a", firstSeen: Date(timeIntervalSince1970: 0))
        profile.record(asn: 15169, port: 443)
        let anomalies = AnomalyScorer.evaluate(
            asn: 13335,
            port: 4444,
            profile: profile,
            now: Date(timeIntervalSince1970: 1000), // past 15 min window
            learningWindow: learningWindow
        )
        #expect(anomalies.contains(.newASN(13335)))
        #expect(anomalies.contains(.newPort(4444)))
    }

    @Test("known dimensions after learning are not anomalies")
    func knownIsQuiet() {
        var profile = AppBehaviorProfile(app: "a", firstSeen: Date(timeIntervalSince1970: 0))
        profile.record(asn: 15169, port: 443)
        let anomalies = AnomalyScorer.evaluate(
            asn: 15169,
            port: 443,
            profile: profile,
            now: Date(timeIntervalSince1970: 1000),
            learningWindow: learningWindow
        )
        #expect(anomalies.isEmpty)
    }

    @Test("a nil ASN or common ephemeral port is never scored")
    func ignoresUnknownASNandEphemeral() {
        var profile = AppBehaviorProfile(app: "a", firstSeen: Date(timeIntervalSince1970: 0))
        profile.record(asn: 15169, port: 443)
        // nil ASN (private/unknown) → no ASN anomaly.
        #expect(AnomalyScorer.evaluate(
            asn: nil,
            port: 443,
            profile: profile,
            now: Date(timeIntervalSince1970: 1000),
            learningWindow: learningWindow
        ).isEmpty)
        // An ephemeral source-side port is noise, not a signal.
        #expect(!AnomalyScorer.evaluate(
            asn: 15169,
            port: 54321,
            profile: profile,
            now: Date(timeIntervalSince1970: 1000),
            learningWindow: learningWindow
        ).contains(.newPort(54321)))
    }
}
