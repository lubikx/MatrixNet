import Foundation
import Testing
@testable import MatrixNetModel

private struct ExpectedWatchpointRule {
    let template: WatchpointTemplate
    let trigger: WatchpointTrigger
    let threshold: Double?
    let name: String
}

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
            .custom
        ])
    }

    @Test("templates create enabled notify rules with expected triggers and thresholds")
    func makeRuleDefaults() {
        let expectations: [ExpectedWatchpointRule] = [
            .init(template: .threatConnection, trigger: .threatConnection, threshold: 10, name: "Threat connection"),
            .init(template: .torExit, trigger: .torExit, threshold: 10, name: "Tor exit"),
            .init(template: .dnsLeak, trigger: .dnsLeak, threshold: 10, name: "DNS leak"),
            .init(template: .unsignedProcess, trigger: .unsignedProcess, threshold: 10, name: "Unsigned process"),
            .init(template: .highUpload, trigger: .highUpload, threshold: 50, name: "High upload"),
            .init(template: .custom, trigger: .threatConnection, threshold: 10, name: "New watchpoint")
        ]

        for expectation in expectations {
            let id = UUID()
            let rule = expectation.template.makeRule(id: id)

            #expect(rule.id == id)
            #expect(rule.name == expectation.name)
            #expect(rule.enabled)
            #expect(rule.appScope == nil)
            #expect(rule.trigger == expectation.trigger)
            #expect(rule.action == .notify)
            #expect(rule.shortcutName == nil)
            #expect(rule.uploadThresholdMbPerMin == expectation.threshold)
        }
    }
}
