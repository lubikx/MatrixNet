import Foundation

public struct DNSLeakEvidence: Identifiable, Sendable, Equatable {
    public let app: String
    public let destination: String
    public let interfaceName: String
    public let lastSeen: Date

    public var id: String {
        [app, destination, interfaceName].joined(separator: "\u{1F}")
    }

    public init(app: String, destination: String, interfaceName: String, lastSeen: Date) {
        self.app = app
        self.destination = destination
        self.interfaceName = interfaceName
        self.lastSeen = lastSeen
    }
}

public struct DNSLeakBannerSummary: Sendable, Equatable {
    public let primary: DNSLeakEvidence
    public let extraCount: Int
    public let affectedApps: [String]

    public var packetSearchQuery: String {
        primary.destination
    }

    public static func build(from leaks: [DNSLeakEvidence]) -> DNSLeakBannerSummary? {
        guard let primary = leaks.max(by: { $0.lastSeen < $1.lastSeen }) else { return nil }
        let affectedApps = Array(Set(leaks.map(\.app))).sorted()
        return DNSLeakBannerSummary(
            primary: primary,
            extraCount: max(leaks.count - 1, 0),
            affectedApps: affectedApps
        )
    }
}
