import Foundation
import MatrixNetModel
import Observation

/// Owns the user's watchpoint rules and carries out their actions when the live
/// pipeline reports a matching event. Rules persist in preferences; actions are
/// injected closures so the controller stays decoupled from capture and AppKit.
@MainActor
@Observable
final class WatchpointController {
    /// The editable rule list. Mutating it schedules a debounced save, so
    /// typing in a rule's name/shortcut field doesn't encode+write the whole
    /// list on every keystroke.
    var rules: [Watchpoint] {
        didSet { scheduleSave() }
    }

    @ObservationIgnored private var engine = WatchpointEngine()
    @ObservationIgnored private let notifier = WatchpointNotifier()
    @ObservationIgnored private var saveTask: Task<Void, Never>?
    /// Smooths per-app upload rate over a window so a one-second burst isn't
    /// extrapolated ×60 into a false high-upload alert.
    @ObservationIgnored private var uploadRate = UploadRateWindow(windowSeconds: 30)

    /// Saves the last minute of capture to a file; set by the app so the
    /// controller need not know about the capture model. Returns the URL saved.
    @ObservationIgnored var onSaveRecording: (() -> Void)?
    /// Runs a named macOS Shortcut; set by the app.
    @ObservationIgnored var onRunShortcut: ((String) -> Void)?

    init() {
        rules = WatchpointStore.load()
    }

    /// Coalesces rapid rule edits into a single persistence write ~0.4 s after
    /// the last change.
    private func scheduleSave() {
        saveTask?.cancel()
        let snapshot = rules
        saveTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled else { return }
            WatchpointStore.save(snapshot)
            self?.saveTask = nil
        }
    }

    /// Writes any debounce-pending rule edit immediately. Call on app
    /// termination: an edit made within the debounce window would otherwise
    /// die with the pending task and be lost.
    func flushPendingSave() {
        guard saveTask != nil else { return }
        saveTask?.cancel()
        saveTask = nil
        WatchpointStore.save(rules)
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
        uploadRate.reset()
    }

    /// Feeds per-app cumulative upload byte counts; the controller derives each
    /// app's windowed MB/min and raises a high-upload event when a rule's
    /// threshold is met.
    func tickUploads(_ perApp: [(app: String, bytesOut: UInt64)], now: Date = Date()) {
        // Feed the window even with no rule so a later-enabled rule measures from
        // a real anchor rather than a cold start.
        let evaluate = hasEnabledRule(for: .highUpload)
        for entry in perApp {
            guard let mbPerMin = uploadRate.rate(app: entry.app, cumulativeBytes: entry.bytesOut, now: now),
                  evaluate else { continue }
            let event = WatchpointEvent(
                app: entry.app,
                trigger: .highUpload,
                detail: String(format: String(localized: "%.1f MB/min"), mbPerMin),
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
