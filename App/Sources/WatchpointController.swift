import Foundation
import MatrixNetModel
import Observation

/// Owns the user's watchpoint rules and carries out their actions when the live
/// pipeline reports a matching event. Rules persist in preferences; actions are
/// injected closures so the controller stays decoupled from capture and AppKit.
@MainActor
@Observable
final class WatchpointController {
    /// The editable rule list. Mutating it persists immediately.
    var rules: [Watchpoint] {
        didSet { WatchpointStore.save(rules) }
    }

    @ObservationIgnored private var engine = WatchpointEngine()
    @ObservationIgnored private let notifier = WatchpointNotifier()
    /// Last-seen cumulative upload bytes per app, for the high-upload rate.
    @ObservationIgnored private var lastUploadBytes: [String: (bytes: UInt64, at: Date)] = [:]

    /// Saves the last minute of capture to a file; set by the app so the
    /// controller need not know about the capture model. Returns the URL saved.
    @ObservationIgnored var onSaveRecording: (() -> Void)?
    /// Runs a named macOS Shortcut; set by the app.
    @ObservationIgnored var onRunShortcut: ((String) -> Void)?

    init() {
        rules = WatchpointStore.load()
    }

    /// Whether any enabled rule listens for `trigger` — lets callers skip the
    /// (sometimes non-trivial) work of building an event nobody wants.
    func hasEnabledRule(for trigger: WatchpointTrigger) -> Bool {
        rules.contains { $0.enabled && $0.trigger == trigger }
    }

    /// Feeds one discrete event through the engine and performs any firings.
    func handle(app: String, trigger: WatchpointTrigger, detail: String, now: Date = Date()) {
        let event = WatchpointEvent(app: app, trigger: trigger, detail: detail)
        perform(engine.evaluate(event, rules: rules, now: now))
    }

    /// Drops the per-app upload baselines. Call at a packet-capture start/stop
    /// boundary: the aggregator switches the app-traffic source there (packet
    /// overlay ⇄ NStat session totals), so a raw delta across the switch is
    /// meaningless — hundreds of MB in one tick — and would falsely trip a
    /// high-upload rule for every busy app. Resetting makes the next tick
    /// re-establish a baseline instead of diffing across the discontinuity.
    func resetUploadBaseline() {
        lastUploadBytes.removeAll()
    }

    /// Feeds per-app cumulative upload byte counts; the controller derives each
    /// app's MB/min and raises a high-upload event when a rule's threshold is met.
    func tickUploads(_ perApp: [(app: String, bytesOut: UInt64)], now: Date = Date()) {
        guard hasEnabledRule(for: .highUpload) else {
            // Still track so a later-enabled rule has a baseline, but cheaply.
            for entry in perApp {
                lastUploadBytes[entry.app] = (entry.bytesOut, now)
            }
            return
        }
        for entry in perApp {
            defer { lastUploadBytes[entry.app] = (entry.bytesOut, now) }
            guard let previous = lastUploadBytes[entry.app] else { continue }
            let seconds = now.timeIntervalSince(previous.at)
            guard seconds > 0, entry.bytesOut >= previous.bytes else { continue }
            let mbPerMin = Double(entry.bytesOut - previous.bytes) / 1_000_000 / seconds * 60
            let event = WatchpointEvent(
                app: entry.app,
                trigger: .highUpload,
                detail: String(format: "%.1f MB/min", mbPerMin),
                uploadMbPerMin: mbPerMin
            )
            perform(engine.evaluate(event, rules: rules, now: now))
        }
    }

    private func perform(_ firings: [WatchpointFiring]) {
        for firing in firings {
            switch firing.action {
            case .notify:
                notifier.notify(firing)
            case .saveRecording:
                onSaveRecording?()
            case .runShortcut:
                if let name = firing.shortcutName, !name.isEmpty { onRunShortcut?(name) }
            }
        }
    }
}
