import Foundation

/// One app's history entries collapsed into a single aggregated row for the
/// History tab's grouped mode — the persistence-layer twin of the model's
/// `ConnectionGrouping`, so views render groups instead of aggregating inline.
public struct AppHistoryGroup: Identifiable {
    public let appName: String
    public let records: [ConnectionHistoryRecord]

    public init(appName: String, records: [ConnectionHistoryRecord]) {
        self.appName = appName
        self.records = records
    }

    public var id: String {
        appName
    }

    public var bytesIn: Int {
        records.reduce(0) { $0 + $1.bytesIn }
    }

    public var bytesOut: Int {
        records.reduce(0) { $0 + $1.bytesOut }
    }

    public var totalBytes: Int {
        bytesIn + bytesOut
    }

    public var hostCount: Int {
        Set(records.map(\.remoteHost)).count
    }

    public var lastSeen: Date {
        records.map(\.lastSeen).max() ?? .distantPast
    }
}

/// Collapses flat history records into per-app groups for the aggregated view.
public enum HistoryGrouping {
    /// Groups by app name, biggest total first; equal totals sort alphabetically.
    public static func byApp(_ records: [ConnectionHistoryRecord]) -> [AppHistoryGroup] {
        Dictionary(grouping: records, by: \.appName)
            .map { AppHistoryGroup(appName: $0.key, records: $0.value) }
            .sorted { lhs, rhs in
                lhs.totalBytes != rhs.totalBytes ? lhs.totalBytes > rhs.totalBytes : lhs.appName < rhs.appName
            }
    }
}
