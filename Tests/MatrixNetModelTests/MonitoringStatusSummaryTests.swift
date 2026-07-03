import Testing
@testable import MatrixNetModel

@Suite("MonitoringStatusSummary")
struct MonitoringStatusSummaryTests {
    @Test("worst severity follows status order")
    func worstSeverityUsesEnumOrder() {
        #expect(MonitoringStatusSummary.worstSeverity([
            MonitoringStatusEntry(id: .passiveMonitor, severity: .ok, isActive: true, count: nil),
            MonitoringStatusEntry(id: .helper, severity: .info, isActive: false, count: nil),
            MonitoringStatusEntry(id: .dnsLeaks, severity: .danger, isActive: true, count: 2),
            MonitoringStatusEntry(id: .packetCapture, severity: .advisory, isActive: false, count: nil)
        ]) == .danger)
        #expect(MonitoringStatusSummary.worstSeverity([]) == .ok)
    }

    @Test("all healthy entries aggregate to ok")
    func allHealthyEntriesAggregateToOk() {
        let entries = MonitoringStatusSummary.build(
            isMonitoring: true,
            activeCount: 5,
            helperReady: true,
            isCapturing: true,
            dnsLeakCount: 0
        )

        #expect(MonitoringStatusSummary.worstSeverity(entries) == .ok)
    }

    @Test("paused passive monitor is informational")
    func pausedPassiveMonitorIsInfo() {
        let entries = MonitoringStatusSummary.build(
            isMonitoring: false,
            activeCount: 0,
            helperReady: true,
            isCapturing: false,
            dnsLeakCount: 0
        )

        #expect(entries.first { $0.id == .passiveMonitor } == MonitoringStatusEntry(
            id: .passiveMonitor,
            severity: .info,
            isActive: false,
            count: nil
        ))
    }

    @Test("helper not ready is informational")
    func helperNotReadyIsInfo() {
        let entries = MonitoringStatusSummary.build(
            isMonitoring: true,
            activeCount: 0,
            helperReady: false,
            isCapturing: false,
            dnsLeakCount: 0
        )

        #expect(entries.first { $0.id == .helper } == MonitoringStatusEntry(
            id: .helper,
            severity: .info,
            isActive: false,
            count: nil
        ))
    }

    @Test("active packet capture is ok")
    func activePacketCaptureIsOk() {
        let entries = MonitoringStatusSummary.build(
            isMonitoring: true,
            activeCount: 3,
            helperReady: true,
            isCapturing: true,
            dnsLeakCount: 0
        )

        #expect(entries.first { $0.id == .packetCapture } == MonitoringStatusEntry(
            id: .packetCapture,
            severity: .ok,
            isActive: true,
            count: nil
        ))
    }

    @Test("dns leaks are danger and active connections are informational")
    func dnsLeaksAreDangerAndActiveConnectionsAreInformational() {
        let entries = MonitoringStatusSummary.build(
            isMonitoring: true,
            activeCount: 4,
            helperReady: true,
            isCapturing: true,
            dnsLeakCount: 2
        )

        #expect(entries == [
            MonitoringStatusEntry(id: .passiveMonitor, severity: .ok, isActive: true, count: nil),
            MonitoringStatusEntry(id: .packetCapture, severity: .ok, isActive: true, count: nil),
            MonitoringStatusEntry(id: .helper, severity: .ok, isActive: true, count: nil),
            MonitoringStatusEntry(id: .dnsLeaks, severity: .danger, isActive: true, count: 2),
            MonitoringStatusEntry(id: .activeConnections, severity: .info, isActive: true, count: 4)
        ])
    }
}
