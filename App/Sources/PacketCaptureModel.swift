import Darwin
import Foundation
import MatrixNetCapture
import MatrixNetDissection
import MatrixNetModel
import MatrixNetPcap
import MatrixNetXPC
import Observation
import ServiceManagement

/// A dissected packet ready for display in the packet analyzer.
struct PacketRow: Identifiable {
    let id: UInt64
    let timestamp: Date
    let processName: String
    let pid: Int32
    let direction: TrafficDirection
    let summary: String
    let protocolPath: [String]
    /// The captured bytes and their link framing, kept so the detail view can
    /// re-dissect a *single* selected packet into a full field tree on demand.
    /// The live stream dissects lightly (no field tree) for the list, which is the
    /// expensive part to build per packet — see `didCapture`.
    let bytes: [UInt8]
    let linkType: LinkLayerType

    var highestProtocol: String {
        protocolPath.last ?? "?"
    }
}

/// Drives the privileged capture helper: registration via `SMAppService`, the XPC
/// connection, and turning streamed `WirePacket`s into dissected `PacketRow`s.
/// Entirely opt-in — the connection monitor works without any of this.
@MainActor
@Observable
final class PacketCaptureModel: NSObject, @unchecked Sendable {
    enum HelperState: Equatable {
        case notRegistered
        case requiresApproval
        case enabled
    }

    private(set) var helperState: HelperState = .notRegistered
    private(set) var isCapturing = false
    /// True from startCapture() until its XPC reply lands. isCapturing only
    /// flips on that reply, so without this a second click mid-handshake passed
    /// the re-entrancy guard, invalidated the first connection, and let the two
    /// replies race the final isCapturing/lastError state.
    private var isStarting = false
    private(set) var lastError: String?
    private(set) var packets: [PacketRow] = []
    private(set) var encryptionObservations: [EncryptionObservation] = []
    private var captureSession: UUID?

    /// Apps currently observed leaking cleartext DNS past the system tunnel,
    /// keyed by app + destination + interface (most-recent wins). Populated
    /// only while capturing; cleared when capture ends.
    private(set) var dnsLeaks: [DNSLeakEvent] = []
    private var dnsLeakByID: [String: DNSLeakEvent] = [:]
    private let dnsLeakNotifier = DNSLeakNotifier()

    /// The connection aggregator captured packets are attributed to (set at
    /// launch). Lets the connections table and top talkers show real per-flow
    /// bytes while capturing — even traffic a proxy hides from NetworkStatistics.
    var attribution: ConnectionAggregator?

    /// Evaluates user watchpoint rules against DNS-leak observations; set at launch.
    var watchpoints: WatchpointController?

    private let daemon = SMAppService.daemon(plistName: CaptureXPC.helperPlistName)
    private var connection: NSXPCConnection?
    private var nextID: UInt64 = 0
    private let maxPackets = 5000
    /// Refreshes the helper registration state from the system.
    func refreshState() {
        switch daemon.status {
        case .enabled: helperState = .enabled
        case .requiresApproval: helperState = .requiresApproval
        default: helperState = .notRegistered
        }
    }

    /// Registers the helper (first run) and guides the user to approve it.
    func enableHelper() {
        do {
            try daemon.register()
        } catch {
            lastError = "Registration failed: \(error.localizedDescription)"
        }
        refreshState()
        if helperState != .enabled {
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    /// Removes the helper.
    func disableHelper() {
        stopCapture()
        try? daemon.unregister()
        refreshState()
    }

    /// Unregisters then re-registers the helper. Needed after an app update: the
    /// previously-registered daemon keeps running the *old* helper binary until
    /// it is re-registered, so capture would silently use stale code.
    func reinstallHelper() {
        stopCapture()
        try? daemon.unregister()
        lastError = nil
        enableHelper()
    }

    func startCapture() {
        guard !isCapturing, !isStarting else { return }
        lastError = nil
        refreshState()
        guard helperState == .enabled else {
            enableHelper()
            return
        }
        isStarting = true
        // After an interruption the dead connection is still referenced here;
        // replacing it without invalidating first would deallocate a live
        // NSXPCConnection, which Apple documents as a programming error (its
        // handlers and resources are only released by invalidate()).
        connection?.invalidate()
        connection = nil
        let connection = NSXPCConnection(machServiceName: CaptureXPC.machServiceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: CaptureControl.self)
        connection.exportedInterface = NSXPCInterface(with: CaptureClient.self)
        connection.exportedObject = makeBatchReceiver()
        connection.invalidationHandler = { [weak self, weak connection] in
            Task { @MainActor in
                guard let self, self.connection === connection else { return }
                // Only report an invalidation that ended a live capture: a
                // deliberate stopCapture() has already cleared isCapturing by
                // the time this async handler runs.
                if self.isCapturing {
                    self.lastError = "Helper connection closed — press Start to reconnect."
                }
                self.isStarting = false
                self.isCapturing = false
                self.endAttributionSession()
            }
        }
        connection.interruptionHandler = { [weak self, weak connection] in
            Task { @MainActor in
                guard let self, self.connection === connection else { return }
                self.isStarting = false
                self.isCapturing = false
                self.lastError = "Helper interrupted — press Start to reconnect."
                self.endAttributionSession()
            }
        }
        connection.resume()
        self.connection = connection
        requestCapture(on: connection)
    }

    private func makeBatchReceiver() -> CaptureBatchReceiver {
        let session = UUID()
        captureSession = session
        encryptionObservations = []
        return CaptureBatchReceiver { [weak self] rows, names, observations in
            guard let self, captureSession == session else { return }
            if let observations {
                encryptionObservations = observations
            }
            append(rows, names: names)
        }
    }

    private func requestCapture(on connection: NSXPCConnection) {
        // Both closures guard on `self.connection === connection` (matching the
        // invalidation/interruption handlers above): a reply from a connection
        // that has since been replaced must not overwrite the current session's
        // isCapturing/lastError.
        let proxy = connection.remoteObjectProxyWithErrorHandler { [weak self, weak connection] error in
            Task { @MainActor in
                guard let self, self.connection === connection else { return }
                self.isStarting = false
                self.isCapturing = false
                self.captureSession = nil
                self.lastError = error.localizedDescription
            }
        } as? CaptureControl
        guard let proxy else {
            isStarting = false
            captureSession = nil
            return
        }
        proxy.startCapture(bpfFilter: nil) { [weak self, weak connection] success, error in
            Task { @MainActor in
                guard let self, self.connection === connection else { return }
                self.isStarting = false
                self.isCapturing = success
                // The app-traffic source flips to the packet overlay on success;
                // drop upload baselines so the switch isn't read as a spike.
                if success {
                    self.watchpoints?.resetUploadBaseline()
                }
                if !success {
                    self.captureSession = nil
                    self.lastError = error ?? "Capture failed to start"
                }
            }
        }
    }

    func stopCapture() {
        (connection?.remoteObjectProxy as? CaptureControl)?.stopCapture()
        connection?.invalidate()
        connection = nil
        isStarting = false
        isCapturing = false
        endAttributionSession()
    }

    /// Tells the aggregator the packet-derived overlay is over, so the merged
    /// usage/traffic views fall back to the live NStat figures instead of
    /// freezing at the last captured totals (idempotent; also fired when the
    /// helper connection dies mid-capture).
    private func endAttributionSession() {
        captureSession = nil
        dnsLeaks.removeAll()
        dnsLeakByID.removeAll()
        // The app-traffic source flips back to NStat totals here; drop the
        // upload baselines so a high-upload watchpoint doesn't trip on the jump.
        watchpoints?.resetUploadBaseline()
        guard let attribution else { return }
        Task { await attribution.endCaptureSession() }
    }

    func clear() {
        packets.removeAll()
    }

    /// Auto-saves the last 60 seconds of capture to a timestamped pcapng under
    /// Application Support (no save panel) — the watchpoint "save recording"
    /// action. Returns silently if there is nothing to write.
    func saveFlightRecording() {
        let all = packets
        guard let end = all.map(\.timestamp).max() else { return }
        let keep = Set(RetrospectiveWindow.indices(timestamps: all.map(\.timestamp), endingAt: end, seconds: 60))
        let selected = all.enumerated().filter { keep.contains($0.offset) }.map(\.element)
        guard !selected.isEmpty,
              let directory = try? FileManager.default
              .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
              .appendingPathComponent("MatrixNet/FlightRecordings", isDirectory: true) else { return }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let stamp = Int(end.timeIntervalSince1970)
        let url = directory.appendingPathComponent("watchpoint-\(stamp).pcapng")

        // Serialize (multi-MB) and write off the main actor — this can fire from
        // a watchpoint on the ~1s tick, and blocking the main thread there is the
        // exact anti-pattern the perf work removed elsewhere.
        let records = Self.pcapngRecords(for: selected)
        Task.detached(priority: .utility) {
            try? Data(PcapNGWriter.pcapng(records: records)).write(to: url)
        }
    }

    /// Builds pcapng records (with per-packet process attribution) from rows.
    static func pcapngRecords(for rows: [PacketRow]) -> [(linkType: UInt32, record: CapturedRecord)] {
        rows.map { packet in
            let comment = packet.pid > 0 ? "\(packet.processName) (pid \(packet.pid))" : nil
            return (pcapLinkType(packet.linkType), CapturedRecord(
                timestampMicros: UInt64(packet.timestamp.timeIntervalSince1970 * 1_000_000),
                originalLength: packet.bytes.count,
                data: packet.bytes,
                comment: comment
            ))
        }
    }

    /// Maps a captured packet's link layer to its pcap DLT.
    static func pcapLinkType(_ linkType: LinkLayerType) -> UInt32 {
        switch linkType {
        case .ethernet: PcapLinkType.ethernet
        case .rawIP: PcapLinkType.raw
        case .nullLoopback: PcapLinkType.nullLoopback
        }
    }

    private func append(_ rows: [DissectedRow], names: [Int32: String]) {
        for row in rows {
            packets.append(PacketRow(
                id: nextID,
                timestamp: Date(timeIntervalSince1970: row.packet.timestamp),
                processName: names[row.packet.pid] ?? row.packet.processName,
                pid: row.packet.pid,
                direction: row.packet.captureDirection,
                summary: row.dissected.summary,
                protocolPath: row.dissected.protocolPath,
                bytes: row.bytes,
                linkType: row.linkType
            ))
            nextID += 1
        }
        if packets.count > maxPackets {
            packets.removeFirst(packets.count - maxPackets)
        }
        detectDNSLeaks(rows, names: names)
        attribute(rows)
    }

    /// Flags cleartext DNS that escaped the system tunnel on a physical
    /// interface (DNS leak). Uses per-packet ground truth from PKTAP — the
    /// egress interface and direction — so a fake-IP proxy cannot mask it.
    private func detectDNSLeaks(_ rows: [DissectedRow], names: [Int32: String]) {
        guard ProxyInfo.isSystemTunneled else { return }
        let enabled = Preferences(defaults: SharedMetricsStore.sharedDefaults ?? .standard).dnsLeakAlertsEnabled
        for row in rows {
            guard let tuple = row.dissected.fiveTuple else { continue }
            let processName = names[row.packet.pid] ?? row.packet.processName
            let observation = DNSLeakDetector.Observation(
                proto: tuple.proto,
                destination: tuple.destination,
                direction: row.packet.captureDirection,
                interfaceName: row.packet.interfaceName,
                isTunnelProcess: ProxyInfo.isTunnel(processName)
            )
            guard DNSLeakDetector.isLeak(observation, systemTunneled: true) else { continue }
            let event = DNSLeakEvent(
                app: processName,
                destination: "\(tuple.destination.address):\(tuple.destination.port)",
                interfaceName: row.packet.interfaceName,
                lastSeen: Date(timeIntervalSince1970: row.packet.timestamp)
            )
            dnsLeakByID[event.id] = event
            dnsLeakNotifier.notify(event, enabled: enabled)
            watchpoints?.handle(app: processName, trigger: .dnsLeak, detail: event.destination)
        }
        let merged = dnsLeakByID.values.sorted { lhs, rhs in
            if lhs.lastSeen != rhs.lastSeen {
                return lhs.lastSeen > rhs.lastSeen
            }
            return lhs.id < rhs.id
        }
        if merged != dnsLeaks {
            dnsLeaks = merged
        }
    }

    /// Forwards captured packets to the aggregator (off the main actor) so real
    /// per-connection/per-app byte totals accumulate while capturing, and records
    /// any SNI/DNS hostnames so connections show the host the app actually
    /// requested (preferred over reverse DNS).
    private func attribute(_ rows: [DissectedRow]) {
        guard let attribution else { return }
        let attributions = rows.compactMap { row -> ConnectionAggregator.PacketAttribution? in
            guard let tuple = row.dissected.fiveTuple else { return nil }
            return ConnectionAggregator.PacketAttribution(
                flowKey: tuple.flowKey,
                pid: row.packet.pid,
                inbound: row.packet.direction == 2,
                bytes: row.packet.originalLength
            )
        }
        let hostnames = rows.flatMap(\.dissected.hostnames).map {
            ConnectionAggregator.HostnameEntry(name: $0.name, ip: $0.ip)
        }
        let fingerprints = rows.compactMap { row -> ConnectionAggregator.FingerprintEntry? in
            guard let ja4 = row.dissected.tlsClientFingerprint, let tuple = row.dissected.fiveTuple else { return nil }
            return ConnectionAggregator.FingerprintEntry(ja4: ja4, flowKey: tuple.flowKey, pid: row.packet.pid)
        }
        let segments = rows.compactMap { row -> ConnectionAggregator.TCPSegmentEntry? in
            guard let tcp = row.dissected.tcpSegment, let tuple = row.dissected.fiveTuple else { return nil }
            return ConnectionAggregator.TCPSegmentEntry(
                segment: tcp,
                timestampMicros: UInt64((row.packet.timestamp * 1_000_000).rounded()),
                inbound: row.packet.direction == 2,
                flowKey: tuple.flowKey,
                pid: row.packet.pid
            )
        }
        guard !attributions.isEmpty || !hostnames.isEmpty || !fingerprints.isEmpty || !segments.isEmpty else { return }
        // Hand each kind over as one batch (one actor hop apiece) instead of one
        // `await` per item: a TCP-heavy batch previously cost ~one hop per segment
        // (each also re-entering the correlator), thrashing the shared aggregator.
        Task.detached {
            if !attributions.isEmpty {
                await attribution.attributePackets(attributions)
            }
            if !hostnames.isEmpty {
                await attribution.recordHostnames(hostnames)
            }
            if !fingerprints.isEmpty {
                await attribution.recordFingerprints(fingerprints)
            }
            if !segments.isEmpty {
                await attribution.recordTCPSegments(segments)
            }
        }
    }
}
