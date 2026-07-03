public enum InteractionSeverity: Int, Sendable, Comparable {
    case info
    case advisory
    case danger

    public static func < (lhs: InteractionSeverity, rhs: InteractionSeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

public enum InteractionStatusKind: String, Sendable {
    case threats
    case dnsLeaks
    case proxyMetering
    case monitoringPaused
    case allClear
}

public struct InteractionStatusInput: Sendable, Equatable {
    public let activeCount: Int
    public let threatCount: Int
    public let dnsLeakCount: Int
    public let proxyShare: Double
    public let isMonitoring: Bool
    public let isCapturing: Bool

    public init(
        activeCount: Int,
        threatCount: Int,
        dnsLeakCount: Int,
        proxyShare: Double,
        isMonitoring: Bool,
        isCapturing: Bool
    ) {
        self.activeCount = activeCount
        self.threatCount = threatCount
        self.dnsLeakCount = dnsLeakCount
        self.proxyShare = proxyShare
        self.isMonitoring = isMonitoring
        self.isCapturing = isCapturing
    }
}

public struct InteractionStatusItem: Identifiable, Sendable, Equatable {
    public let id: InteractionStatusKind
    public let severity: InteractionSeverity
    public let count: Int?

    public init(id: InteractionStatusKind, severity: InteractionSeverity, count: Int?) {
        self.id = id
        self.severity = severity
        self.count = count
    }
}

public enum InteractionStatusSummary {
    public static func build(_ input: InteractionStatusInput) -> [InteractionStatusItem] {
        var items: [InteractionStatusItem] = []

        if input.threatCount > 0 {
            items.append(InteractionStatusItem(id: .threats, severity: .danger, count: input.threatCount))
        }

        if input.dnsLeakCount > 0 {
            items.append(InteractionStatusItem(id: .dnsLeaks, severity: .danger, count: input.dnsLeakCount))
        }

        if input.proxyShare > 0, !input.isCapturing {
            items.append(InteractionStatusItem(id: .proxyMetering, severity: .advisory, count: nil))
        }

        if !input.isMonitoring {
            items.append(InteractionStatusItem(id: .monitoringPaused, severity: .info, count: nil))
        }

        if items.isEmpty {
            return [InteractionStatusItem(id: .allClear, severity: .info, count: nil)]
        }

        return items
    }
}
