import Foundation
import Testing
@testable import MatrixNetModel

@Suite("RetrospectiveWindow")
struct RetrospectiveWindowTests {
    /// Selects the indices of items whose timestamp falls within `seconds`
    /// before `endingAt`, over a list of (index, secondsAgo) pairs.
    private func selected(_ agosAndSeconds: (agos: [Double], window: Double)) -> [Int] {
        let now = Date(timeIntervalSince1970: 10000)
        let stamps = agosAndSeconds.agos.map { now.addingTimeInterval(-$0) }
        return RetrospectiveWindow.indices(timestamps: stamps, endingAt: now, seconds: agosAndSeconds.window)
    }

    @Test("keeps only items within the window, inclusive of the boundary")
    func withinWindow() {
        // secondsAgo: 0, 30, 59.9, 60 (boundary), 61, 120
        #expect(selected((agos: [0, 30, 59.9, 60, 61, 120], window: 60)) == [0, 1, 2, 3])
    }

    @Test("ignores items with timestamps in the future relative to end")
    func futureIgnored() {
        // A packet stamped after `now` (clock skew) is not part of the past window.
        #expect(selected((agos: [-5, 0, 10], window: 60)) == [1, 2])
    }

    @Test("an empty list selects nothing")
    func empty() {
        #expect(selected((agos: [], window: 60)).isEmpty)
    }

    @Test("a zero or negative window selects nothing")
    func nonPositiveWindow() {
        #expect(selected((agos: [0, 1, 2], window: 0)).isEmpty)
        #expect(selected((agos: [0, 1, 2], window: -10)).isEmpty)
    }

    @Test("preserves input order of the selected indices")
    func preservesOrder() {
        #expect(selected((agos: [90, 10, 200, 5, 45], window: 60)) == [1, 3, 4])
    }
}
