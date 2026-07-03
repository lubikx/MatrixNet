import Darwin
import Testing
@testable import MatrixNetCapture

/// Call counters for the injected fake framework functions. C-convention
/// function values cannot capture context, so the fakes report through this
/// shared state instead.
private enum FakeNStat {
    nonisolated(unsafe) static var createCalls = 0
    nonisolated(unsafe) static var destroyCalls = 0

    static func makeMonitor() -> NetworkStatisticsMonitor? {
        guard let handle = dlopen(nil, RTLD_NOW) else { return nil }
        return NetworkStatisticsMonitor(
            handle: handle,
            create: { _, _, _ in
                FakeNStat.createCalls += 1
                return OpaquePointer(bitPattern: 0xBADF00D)
            },
            addAllTCP: { _ in 0 },
            addAllUDP: { _ in 0 },
            setDescription: { _, _ in },
            setCounts: { _, _ in },
            setRemoved: { _, _ in },
            queryAll: { _, completion in completion() },
            destroy: { _ in FakeNStat.destroyCalls += 1 }
        )
    }
}

@Suite("NetworkStatisticsMonitor", .serialized)
struct NetworkStatisticsMonitorTests {
    @Test("a second start() without stop() is a no-op instead of leaking the first session")
    func reentrantStartIsRejected() async throws {
        FakeNStat.createCalls = 0
        FakeNStat.destroyCalls = 0

        let monitor = try #require(FakeNStat.makeMonitor())
        _ = monitor.start()
        let second = monitor.start()
        // stop() runs queue.sync, so both start setups have executed by now.
        monitor.stop()
        // The rejected second stream must finish rather than hang its consumer.
        for await _ in second {}

        #expect(FakeNStat.createCalls == 1)
        #expect(FakeNStat.destroyCalls == 1)
    }
}
