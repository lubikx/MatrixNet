import Foundation
import Testing
@testable import MatrixNetModel

@Suite("WatchpointEngine")
struct WatchpointEngineTests {
    private func rule(
        _ trigger: WatchpointTrigger,
        action: WatchpointAction = .notify,
        app: String? = nil,
        enabled: Bool = true,
        uploadThreshold: Double? = nil,
        shortcut: String? = nil
    ) -> Watchpoint {
        Watchpoint(
            id: UUID(),
            name: "rule",
            enabled: enabled,
            appScope: app,
            trigger: trigger,
            action: action,
            shortcutName: shortcut,
            uploadThresholdMbPerMin: uploadThreshold
        )
    }

    private func event(
        _ trigger: WatchpointTrigger,
        app: String = "Safari",
        upload: Double? = nil
    ) -> WatchpointEvent {
        WatchpointEvent(app: app, trigger: trigger, detail: "detail", uploadMbPerMin: upload)
    }

    @Test("fires a matching enabled rule and yields its action")
    func basicMatch() {
        var engine = WatchpointEngine()
        let firings = engine.evaluate(event(.threatConnection), rules: [rule(.threatConnection)], now: Date())
        #expect(firings.count == 1)
        #expect(firings.first?.action == .notify)
        #expect(firings.first?.app == "Safari")
    }

    @Test("ignores disabled rules and non-matching triggers")
    func filtersRules() {
        var engine = WatchpointEngine()
        let rules = [rule(.dnsLeak, enabled: false), rule(.newCountry)]
        #expect(engine.evaluate(event(.dnsLeak), rules: rules, now: Date()).isEmpty)
    }

    @Test("scopes to a specific app when set, matches any when nil")
    func scoping() {
        var engine = WatchpointEngine()
        let scoped = rule(.unsignedProcess, app: "curl")
        #expect(engine.evaluate(event(.unsignedProcess, app: "Safari"), rules: [scoped], now: Date()).isEmpty)
        #expect(engine.evaluate(event(.unsignedProcess, app: "curl"), rules: [scoped], now: Date()).count == 1)
    }

    @Test("high-upload rule fires only at or above its threshold")
    func uploadThreshold() {
        var engine = WatchpointEngine(globalMinGap: 0)
        let rule = rule(.highUpload, uploadThreshold: 10)
        #expect(engine.evaluate(event(.highUpload, upload: 5), rules: [rule], now: Date()).isEmpty)
        #expect(engine.evaluate(event(.highUpload, app: "A", upload: 10), rules: [rule], now: Date()).count == 1)
        #expect(engine.evaluate(event(.highUpload, app: "B", upload: 42), rules: [rule], now: Date()).count == 1)
    }

    @Test("rate-limits repeats per rule and app, but not distinct apps")
    func rateLimit() {
        var engine = WatchpointEngine(perKeyWindow: 60, globalMinGap: 0)
        let rule = rule(.threatConnection)
        let start = Date(timeIntervalSince1970: 0)
        #expect(engine.evaluate(event(.threatConnection, app: "A"), rules: [rule], now: start).count == 1)
        // Same rule + app within the window: suppressed.
        #expect(engine.evaluate(
            event(.threatConnection, app: "A"), rules: [rule], now: start.addingTimeInterval(10)
        ).isEmpty)
        // A different app is a different key: fires.
        #expect(engine.evaluate(
            event(.threatConnection, app: "B"), rules: [rule], now: start.addingTimeInterval(10)
        ).count == 1)
        // After the window elapses, app A fires again.
        #expect(engine.evaluate(
            event(.threatConnection, app: "A"), rules: [rule], now: start.addingTimeInterval(61)
        ).count == 1)
    }

    @Test("carries the shortcut name through to the firing")
    func shortcutPassthrough() {
        var engine = WatchpointEngine()
        let rule = rule(.dnsLeak, action: .runShortcut, shortcut: "Block IP")
        let firing = engine.evaluate(event(.dnsLeak), rules: [rule], now: Date()).first
        #expect(firing?.action == .runShortcut)
        #expect(firing?.shortcutName == "Block IP")
    }

    @Test("multiple matching rules all fire for one event")
    func multipleRules() {
        var engine = WatchpointEngine()
        let rules = [rule(.torExit, action: .notify), rule(.torExit, action: .saveRecording)]
        let actions = Set(engine.evaluate(event(.torExit), rules: rules, now: Date()).map(\.action))
        #expect(actions == [.notify, .saveRecording])
    }
}

@Suite("Watchpoint codable")
struct WatchpointCodableTests {
    @Test("round-trips a rule list through JSON")
    func roundTrip() throws {
        let rules = [
            Watchpoint(
                id: UUID(),
                name: "Threats",
                enabled: true,
                appScope: nil,
                trigger: .threatConnection,
                action: .notify,
                shortcutName: nil,
                uploadThresholdMbPerMin: nil
            ),
            Watchpoint(
                id: UUID(),
                name: "Big upload",
                enabled: true,
                appScope: "Backup",
                trigger: .highUpload,
                action: .saveRecording,
                shortcutName: nil,
                uploadThresholdMbPerMin: 25
            )
        ]
        let data = try JSONEncoder().encode(rules)
        let decoded = try JSONDecoder().decode([Watchpoint].self, from: data)
        #expect(decoded == rules)
    }
}
