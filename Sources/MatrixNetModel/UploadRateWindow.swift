import Foundation

/// Smooths per-app upload rate over a measurement window so a one-second burst
/// (a photo upload, a cloud-sync flush) doesn't get extrapolated ×60 into a
/// false "high upload". Fed each tick with an app's cumulative upload byte
/// count; reports the average MB/min only once a full window has elapsed, then
/// re-anchors for the next window.
public struct UploadRateWindow {
    private var anchors: [String: (bytes: UInt64, at: Date)] = [:]
    private let windowSeconds: TimeInterval

    public init(windowSeconds: TimeInterval = 30) {
        self.windowSeconds = windowSeconds
    }

    /// Forget all anchors — call at a capture start/stop boundary, where the
    /// underlying byte source switches and a cross-boundary delta is meaningless.
    public mutating func reset() {
        anchors.removeAll()
    }

    /// Feeds a cumulative upload byte count for `app`. Returns the average
    /// MB/min over the window and advances the anchor when a full window has
    /// elapsed; otherwise returns `nil` (still accumulating, first sight, or a
    /// counter reset).
    public mutating func rate(app: String, cumulativeBytes: UInt64, now: Date) -> Double? {
        guard let anchor = anchors[app] else {
            anchors[app] = (cumulativeBytes, now)
            return nil
        }
        // A drop means the byte source was reset/switched — re-anchor, no rate.
        guard cumulativeBytes >= anchor.bytes else {
            anchors[app] = (cumulativeBytes, now)
            return nil
        }
        let elapsed = now.timeIntervalSince(anchor.at)
        guard elapsed >= windowSeconds else { return nil }

        let mbPerMin = Double(cumulativeBytes - anchor.bytes) / 1_000_000 / elapsed * 60
        anchors[app] = (cumulativeBytes, now)
        return mbPerMin
    }
}
