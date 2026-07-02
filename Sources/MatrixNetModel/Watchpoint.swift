import Foundation

/// What a watchpoint reacts to — the passive signals MatrixNet already derives.
public enum WatchpointTrigger: String, Codable, CaseIterable, Sendable {
    /// A connection reached a malicious-blocklist address.
    case threatConnection
    /// A connection reached a known Tor exit node.
    case torExit
    /// A known app reached a country it has never reached before.
    case newCountry
    /// An unsigned or ad-hoc-signed process made a connection.
    case unsignedProcess
    /// Cleartext DNS escaped an active VPN/proxy tunnel.
    case dnsLeak
    /// An app's upload rate crossed a threshold (MB/min).
    case highUpload
}

/// What a watchpoint does when it fires. MatrixNet never blocks traffic; these
/// are notifications and side-actions the user opted into.
public enum WatchpointAction: String, Codable, CaseIterable, Sendable {
    /// Post a system notification.
    case notify
    /// Auto-save the last minute of packet capture (flight recorder).
    case saveRecording
    /// Run a named macOS Shortcut, handing the user's own automation the event.
    case runShortcut
}

/// A user-configured rule: when `trigger` happens for a process in `appScope`,
/// perform `action`. Persisted (Codable) in preferences.
public struct Watchpoint: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var enabled: Bool
    /// The process display name to scope to, or `nil` for any process.
    public var appScope: String?
    public var trigger: WatchpointTrigger
    public var action: WatchpointAction
    /// The Shortcut to run, for `.runShortcut`.
    public var shortcutName: String?
    /// The upload rate (MB/min) at or above which `.highUpload` fires.
    public var uploadThresholdMbPerMin: Double?

    public init(
        id: UUID,
        name: String,
        enabled: Bool,
        appScope: String?,
        trigger: WatchpointTrigger,
        action: WatchpointAction,
        shortcutName: String?,
        uploadThresholdMbPerMin: Double?
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.appScope = appScope
        self.trigger = trigger
        self.action = action
        self.shortcutName = shortcutName
        self.uploadThresholdMbPerMin = uploadThresholdMbPerMin
    }
}

/// A fact extracted from the live pipeline, matched against watchpoints.
public struct WatchpointEvent: Sendable {
    public let app: String
    public let trigger: WatchpointTrigger
    public let detail: String
    public let uploadMbPerMin: Double?

    public init(app: String, trigger: WatchpointTrigger, detail: String, uploadMbPerMin: Double? = nil) {
        self.app = app
        self.trigger = trigger
        self.detail = detail
        self.uploadMbPerMin = uploadMbPerMin
    }
}

/// A rule that matched an event and should have its action carried out.
public struct WatchpointFiring: Equatable, Sendable {
    public let ruleID: UUID
    public let trigger: WatchpointTrigger
    public let action: WatchpointAction
    public let app: String
    public let detail: String
    public let shortcutName: String?
}

/// Matches events against watchpoints, with per-(rule, app) rate limiting so a
/// chatty signal fires each rule at most once per window. Pure and stateful:
/// the only state is the last-fired bookkeeping, so it is fully testable.
public struct WatchpointEngine {
    private let perKeyWindow: TimeInterval
    private let globalMinGap: TimeInterval
    private var lastByKey: [String: Date] = [:]
    private var lastAny: Date?

    public init(perKeyWindow: TimeInterval = 60, globalMinGap: TimeInterval = 2) {
        self.perKeyWindow = perKeyWindow
        self.globalMinGap = globalMinGap
    }

    /// Returns the firings for `event` given `rules`, updating rate-limit state.
    /// The global min-gap throttles how often the engine emits *anything* across
    /// events; the per-(rule, app) window throttles each rule individually. Both
    /// halves of one event are allowed to fire in the same evaluate.
    public mutating func evaluate(_ event: WatchpointEvent, rules: [Watchpoint], now: Date) -> [WatchpointFiring] {
        if let lastAny, now.timeIntervalSince(lastAny) < globalMinGap { return [] }
        var firings: [WatchpointFiring] = []
        for rule in rules where matches(rule, event) {
            let key = rule.id.uuidString + "\u{1F}" + event.app
            if let last = lastByKey[key], now.timeIntervalSince(last) < perKeyWindow { continue }
            lastByKey[key] = now
            firings.append(WatchpointFiring(
                ruleID: rule.id,
                trigger: rule.trigger,
                action: rule.action,
                app: event.app,
                detail: event.detail,
                shortcutName: rule.shortcutName
            ))
        }
        if !firings.isEmpty { lastAny = now }
        return firings
    }

    private func matches(_ rule: Watchpoint, _ event: WatchpointEvent) -> Bool {
        guard rule.enabled, rule.trigger == event.trigger else { return false }
        if let scope = rule.appScope, scope != event.app { return false }
        if rule.trigger == .highUpload {
            guard let threshold = rule.uploadThresholdMbPerMin,
                  let rate = event.uploadMbPerMin, rate >= threshold else { return false }
        }
        return true
    }
}
