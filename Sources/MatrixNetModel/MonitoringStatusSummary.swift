public enum MonitoringStatusSeverity: Int, Sendable, Comparable {
    case ok
    case info
    case advisory
    case danger

    public static func < (lhs: MonitoringStatusSeverity, rhs: MonitoringStatusSeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

public enum MonitoringStatusKind: String, Sendable {
    case passiveMonitor
    case packetCapture
    case helper
    case dnsLeaks
    case activeConnections
}

public struct MonitoringStatusEntry: Identifiable, Sendable, Equatable {
    public let id: MonitoringStatusKind
    public let severity: MonitoringStatusSeverity
    public let isActive: Bool
    public let count: Int?

    public init(
        id: MonitoringStatusKind,
        severity: MonitoringStatusSeverity,
        isActive: Bool,
        count: Int?
    ) {
        self.id = id
        self.severity = severity
        self.isActive = isActive
        self.count = count
    }
}

public enum MonitoringStatusSummary {
    public static func build(
        isMonitoring: Bool,
        activeCount: Int,
        helperReady: Bool,
        isCapturing: Bool,
        dnsLeakCount: Int
    ) -> [MonitoringStatusEntry] {
        [
            MonitoringStatusEntry(
                id: .passiveMonitor,
                severity: isMonitoring ? .ok : .info,
                isActive: isMonitoring,
                count: nil
            ),
            MonitoringStatusEntry(
                id: .packetCapture,
                severity: isCapturing ? .ok : .info,
                isActive: isCapturing,
                count: nil
            ),
            MonitoringStatusEntry(
                id: .helper,
                severity: helperReady ? .ok : .info,
                isActive: helperReady,
                count: nil
            ),
            MonitoringStatusEntry(
                id: .dnsLeaks,
                severity: dnsLeakCount > 0 ? .danger : .ok,
                isActive: dnsLeakCount > 0,
                count: dnsLeakCount
            ),
            MonitoringStatusEntry(
                id: .activeConnections,
                severity: .info,
                isActive: activeCount > 0,
                count: activeCount
            ),
        ]
    }

    public static func worstSeverity(_ entries: [MonitoringStatusEntry]) -> MonitoringStatusSeverity {
        entries
            .filter { $0.id != .activeConnections }
            .map(\.severity)
            .max() ?? .ok
    }
}
