import Foundation

/// A per-app behavioural profile: the set of autonomous systems and destination
/// ports an app has been seen using, plus when it was first observed. This is
/// the baseline anomaly scoring compares against — the groundwork for spotting
/// beacon-like or DGA-driven traffic (an app suddenly talking to a new network
/// operator or an unusual port).
public struct AppBehaviorProfile: Codable, Equatable, Sendable {
    public let app: String
    public private(set) var asns: Set<UInt32>
    public private(set) var ports: Set<UInt16>
    public let firstSeen: Date

    public init(app: String, firstSeen: Date, asns: Set<UInt32> = [], ports: Set<UInt16> = []) {
        self.app = app
        self.firstSeen = firstSeen
        self.asns = asns
        self.ports = ports
    }

    public mutating func record(asn: UInt32?, port: UInt16?) {
        if let asn { asns.insert(asn) }
        if let port { ports.insert(port) }
    }

    public func knows(asn: UInt32) -> Bool {
        asns.contains(asn)
    }

    public func knows(port: UInt16) -> Bool {
        ports.contains(port)
    }
}

/// A behavioural deviation from an app's baseline.
public enum BehaviorAnomaly: Equatable, Sendable {
    /// The app reached an autonomous system it had never used before.
    case newASN(UInt32)
    /// The app used a destination port it had never used before.
    case newPort(UInt16)
}

/// Scores one observation against a profile. Novelty during an app's first
/// `learningWindow` is silently absorbed into the baseline (returns nothing);
/// only genuinely new dimensions *after* the learning window are anomalies.
public enum AnomalyScorer {
    /// Ports at or above this are ephemeral/source-side and carry no signal.
    private static let ephemeralPortFloor: UInt16 = 49152

    public static func evaluate(
        asn: UInt32?,
        port: UInt16?,
        profile: AppBehaviorProfile?,
        now: Date,
        learningWindow: TimeInterval
    ) -> [BehaviorAnomaly] {
        // No profile yet, or still learning: not an anomaly (the caller records
        // the observation into the baseline instead).
        guard let profile, now.timeIntervalSince(profile.firstSeen) >= learningWindow else { return [] }

        var anomalies: [BehaviorAnomaly] = []
        if let asn, !profile.knows(asn: asn) {
            anomalies.append(.newASN(asn))
        }
        if let port, port < ephemeralPortFloor, !profile.knows(port: port) {
            anomalies.append(.newPort(port))
        }
        return anomalies
    }
}
