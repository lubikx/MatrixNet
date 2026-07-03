import Foundation
import Testing
@testable import MatrixNetModel

@Suite("WatchpointTemplate")
struct WatchpointTemplateTests {
    @Test("exposes the supported template choices in menu order")
    func allCases() {
        #expect(WatchpointTemplate.allCases == [
            .threatConnection,
            .torExit,
            .dnsLeak,
            .unsignedProcess,
            .highUpload,
            .custom,
        ])
    }

    @Test("templates create enabled notify rules with expected triggers and thresholds")
    func makeRuleDefaults() {
        let expectations: [(WatchpointTemplate, WatchpointTrigger, Double?, String)] = [
            (.threatConnection, .threatConnection, 10, "Threat connection"),
            (.torExit, .torExit, 10, "Tor exit"),
            (.dnsLeak, .dnsLeak, 10, "DNS leak"),
            (.unsignedProcess, .unsignedProcess, 10, "Unsigned process"),
            (.highUpload, .highUpload, 50, "High upload"),
            (.custom, .threatConnection, 10, "New watchpoint"),
        ]

        for (template, trigger, threshold, name) in expectations {
            let id = UUID()
            let rule = template.makeRule(id: id)

            #expect(rule.id == id)
            #expect(rule.name == name)
            #expect(rule.enabled)
            #expect(rule.appScope == nil)
            #expect(rule.trigger == trigger)
            #expect(rule.action == .notify)
            #expect(rule.shortcutName == nil)
            #expect(rule.uploadThresholdMbPerMin == threshold)
        }
    }
}
