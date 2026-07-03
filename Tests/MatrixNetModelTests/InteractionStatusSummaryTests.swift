import Testing
@testable import MatrixNetModel

@Suite("InteractionStatusSummary")
struct InteractionStatusSummaryTests {
    @Test("danger items are ordered before advisory and info items")
    func dangerItemsLeadInRequiredOrder() {
        let items = InteractionStatusSummary.build(
            InteractionStatusInput(
                activeCount: 12,
                threatCount: 2,
                dnsLeakCount: 1,
                proxyShare: 0.4,
                isMonitoring: false,
                isCapturing: false
            )
        )

        #expect(items == [
            InteractionStatusItem(id: .threats, severity: .danger, count: 2),
            InteractionStatusItem(id: .dnsLeaks, severity: .danger, count: 1),
            InteractionStatusItem(id: .proxyMetering, severity: .advisory, count: nil),
            InteractionStatusItem(id: .monitoringPaused, severity: .info, count: nil)
        ])
        #expect(InteractionSeverity.danger > .advisory)
        #expect(InteractionSeverity.advisory > .info)
    }

    @Test("all clear is emitted when no issue items exist")
    func allClearFallback() {
        let items = InteractionStatusSummary.build(
            InteractionStatusInput(
                activeCount: 4,
                threatCount: 0,
                dnsLeakCount: 0,
                proxyShare: 0,
                isMonitoring: true,
                isCapturing: true
            )
        )

        #expect(items == [
            InteractionStatusItem(id: .allClear, severity: .info, count: nil)
        ])
    }

    @Test("proxied traffic without capture is advisory")
    func proxyTrafficWithoutCaptureIsAdvisory() {
        let items = InteractionStatusSummary.build(
            InteractionStatusInput(
                activeCount: 3,
                threatCount: 0,
                dnsLeakCount: 0,
                proxyShare: 0.2,
                isMonitoring: true,
                isCapturing: false
            )
        )

        #expect(items == [
            InteractionStatusItem(id: .proxyMetering, severity: .advisory, count: nil)
        ])
    }

    @Test("proxied traffic with capture does not produce advisory")
    func proxyTrafficWithCaptureIsClear() {
        let items = InteractionStatusSummary.build(
            InteractionStatusInput(
                activeCount: 3,
                threatCount: 0,
                dnsLeakCount: 0,
                proxyShare: 0.2,
                isMonitoring: true,
                isCapturing: true
            )
        )

        #expect(items.map(\.id) == [.allClear])
    }

    @Test("paused monitoring is informational")
    func pausedMonitoringIsInfo() {
        let items = InteractionStatusSummary.build(
            InteractionStatusInput(
                activeCount: 0,
                threatCount: 0,
                dnsLeakCount: 0,
                proxyShare: 0,
                isMonitoring: false,
                isCapturing: false
            )
        )

        #expect(items == [
            InteractionStatusItem(id: .monitoringPaused, severity: .info, count: nil)
        ])
    }
}
