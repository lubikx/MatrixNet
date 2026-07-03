import Foundation
import Testing
@testable import MatrixNetModel

@Suite("MaintenanceSchedule")
struct MaintenanceScheduleTests {
    private let start = Date(timeIntervalSinceReferenceDate: 800_000_000)

    private func fire(_ schedule: inout MaintenanceSchedule, after seconds: TimeInterval) -> Bool {
        schedule.shouldFire(now: start.addingTimeInterval(seconds))
    }

    @Test("fires on the very first check")
    func firesInitially() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        #expect(fire(&schedule, after: 0))
    }

    @Test("does not fire again while the last attempt is fresh or in flight")
    func suppressedWithinInterval() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        _ = fire(&schedule, after: 0)
        #expect(!fire(&schedule, after: 0))
        #expect(!fire(&schedule, after: 86_399))
    }

    @Test("fires again once the full interval has elapsed")
    func firesAfterInterval() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        _ = fire(&schedule, after: 0)
        #expect(fire(&schedule, after: 86_400))
    }

    @Test("a failed attempt retries after retryDelay, not the full interval")
    func failureRetriesSooner() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        _ = fire(&schedule, after: 0)
        schedule.noteFailure()
        #expect(!fire(&schedule, after: 3_599))
        #expect(fire(&schedule, after: 3_600))
    }

    @Test("a successful attempt after a failed one waits the full interval again")
    func successAfterFailureRestoresInterval() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        _ = fire(&schedule, after: 0)
        schedule.noteFailure()
        #expect(fire(&schedule, after: 3_600))
        #expect(!fire(&schedule, after: 3_600 + 86_399))
        #expect(fire(&schedule, after: 3_600 + 86_400))
    }

    @Test("noteFailure before any attempt is a no-op")
    func failureWithoutAttempt() {
        var schedule = MaintenanceSchedule(interval: 86_400, retryDelay: 3_600)
        schedule.noteFailure()
        #expect(fire(&schedule, after: 0))
    }
}
