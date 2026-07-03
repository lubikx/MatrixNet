import Foundation

public enum WatchpointTemplate: String, CaseIterable, Sendable, Equatable {
    case threatConnection
    case torExit
    case dnsLeak
    case unsignedProcess
    case highUpload
    case custom

    public func makeRule(id: UUID) -> Watchpoint {
        Watchpoint(
            id: id,
            name: name,
            enabled: true,
            appScope: nil,
            trigger: trigger,
            action: .notify,
            shortcutName: nil,
            uploadThresholdMbPerMin: uploadThresholdMbPerMin
        )
    }

    private var name: String {
        switch self {
        case .threatConnection: "Threat connection"
        case .torExit: "Tor exit"
        case .dnsLeak: "DNS leak"
        case .unsignedProcess: "Unsigned process"
        case .highUpload: "High upload"
        // Pure model code cannot call String(localized:). Keep the previous
        // source key so app code can localize the user-visible rule name.
        case .custom: "New watchpoint"
        }
    }

    private var trigger: WatchpointTrigger {
        switch self {
        case .threatConnection, .custom: .threatConnection
        case .torExit: .torExit
        case .dnsLeak: .dnsLeak
        case .unsignedProcess: .unsignedProcess
        case .highUpload: .highUpload
        }
    }

    private var uploadThresholdMbPerMin: Double {
        switch self {
        case .highUpload: 50
        case .threatConnection, .torExit, .dnsLeak, .unsignedProcess, .custom: 10
        }
    }
}
