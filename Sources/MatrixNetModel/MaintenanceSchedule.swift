import Foundation

/// Throttle for a recurring background maintenance job (e.g. the daily
/// SwiftData change-log purge). `shouldFire` returning `true` marks the attempt
/// as taken, which doubles as an in-flight guard — callers report the outcome:
/// silence means success (next attempt a full interval later), `noteFailure()`
/// rewinds so the job retries after the shorter `retryDelay` instead of quietly
/// skipping a whole interval on a transient error.
public struct MaintenanceSchedule: Sendable, Equatable {
    private let interval: TimeInterval
    private let retryDelay: TimeInterval
    /// The moment before which attempts are suppressed, expressed as the
    /// (possibly rewound) time of the last attempt.
    private var lastAttempt: Date

    public init(interval: TimeInterval = 86_400, retryDelay: TimeInterval = 3_600) {
        self.interval = interval
        self.retryDelay = retryDelay
        lastAttempt = .distantPast
    }

    /// True when a new attempt is due; marks the attempt as taken at `now`.
    public mutating func shouldFire(now: Date) -> Bool {
        guard now.timeIntervalSince(lastAttempt) >= interval else { return false }
        lastAttempt = now
        return true
    }

    /// Reports that the attempt taken at the last `shouldFire` failed: the next
    /// attempt becomes due `retryDelay` after that attempt, not a full interval.
    public mutating func noteFailure() {
        guard lastAttempt > .distantPast else { return }
        lastAttempt = lastAttempt.addingTimeInterval(retryDelay - interval)
    }
}
