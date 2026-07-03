import Foundation
import Testing
@testable import MatrixNetModel

@Suite("UploadRateWindow")
struct UploadRateWindowTests {
    private let epoch = Date(timeIntervalSince1970: 0)
    private func at(_ seconds: TimeInterval) -> Date {
        epoch.addingTimeInterval(seconds)
    }

    @Test("first sample establishes an anchor and emits nothing")
    func firstSample() {
        var window = UploadRateWindow(windowSeconds: 30)
        #expect(window.rate(app: "A", cumulativeBytes: 1000, now: at(0)) == nil)
    }

    @Test("emits nothing until a full window has elapsed")
    func withinWindow() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        // 1 s later, +500 KB (a burst): would be 30 MB/min instantaneous, but the
        // window isn't full yet, so nothing is reported.
        #expect(window.rate(app: "A", cumulativeBytes: 500_000, now: at(1)) == nil)
    }

    @Test("reports the average MB/min once the window is full")
    func averageOverWindow() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        _ = window.rate(app: "A", cumulativeBytes: 500_000, now: at(1)) // burst, ignored mid-window
        // 30 s total, 6 MB sent → 12 MB/min average (the burst is smoothed out).
        let rate = window.rate(app: "A", cumulativeBytes: 6_000_000, now: at(30))
        #expect(rate != nil)
        #expect(abs((rate ?? 0) - 12.0) < 0.01)
    }

    @Test("a lone burst averaged over the window stays under a modest threshold")
    func burstIsSmoothed() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        // A single 500 KB burst, then quiet: 0.5 MB over 30 s = 1 MB/min.
        let rate = window.rate(app: "A", cumulativeBytes: 500_000, now: at(30))
        #expect((rate ?? 0) < 2.0)
    }

    @Test("advances the anchor so the next window measures fresh")
    func advancesAnchor() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        _ = window.rate(app: "A", cumulativeBytes: 6_000_000, now: at(30)) // emits, anchor → 6 MB @ 30 s
        // Next window: +3 MB over 30 s = 6 MB/min.
        let rate = window.rate(app: "A", cumulativeBytes: 9_000_000, now: at(60))
        #expect(abs((rate ?? 0) - 6.0) < 0.01)
    }

    @Test("ignores a counter reset (bytes going backwards)")
    func counterReset() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 5_000_000, now: at(0))
        // Cumulative dropped (source switched); re-anchor, emit nothing.
        #expect(window.rate(app: "A", cumulativeBytes: 100, now: at(30)) == nil)
    }

    @Test("reset clears all anchors")
    func resetClears() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        window.reset()
        // After reset the sample at 30 s is a fresh anchor, not a full window.
        #expect(window.rate(app: "A", cumulativeBytes: 6_000_000, now: at(30)) == nil)
    }

    @Test("tracks distinct apps independently")
    func distinctApps() {
        var window = UploadRateWindow(windowSeconds: 30)
        _ = window.rate(app: "A", cumulativeBytes: 0, now: at(0))
        _ = window.rate(app: "B", cumulativeBytes: 0, now: at(10))
        #expect(window.rate(app: "A", cumulativeBytes: 6_000_000, now: at(30)) != nil) // A's window full
        #expect(window.rate(app: "B", cumulativeBytes: 6_000_000, now: at(30)) == nil) // B's isn't
    }
}
