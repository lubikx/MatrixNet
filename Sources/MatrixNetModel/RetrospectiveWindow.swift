import Foundation

/// Selects the tail of a capture buffer that falls within a recent time window —
/// the "flight recorder" primitive. The live packet buffer is memory-resident
/// and dropped by default; when an alert fires (or the user asks), this picks
/// the last N seconds so only that slice is written to disk.
public enum RetrospectiveWindow {
    /// Indices of `timestamps` that lie within `seconds` before `endingAt`
    /// (inclusive of the far boundary, exclusive of the future), preserving
    /// input order. A non-positive window selects nothing.
    public static func indices(timestamps: [Date], endingAt: Date, seconds: TimeInterval) -> [Int] {
        guard seconds > 0 else { return [] }
        let start = endingAt.addingTimeInterval(-seconds)
        return timestamps.indices.filter { index in
            let stamp = timestamps[index]
            return stamp >= start && stamp <= endingAt
        }
    }
}
