import Darwin
import Foundation
import MatrixNetDissection
import MatrixNetModel
import MatrixNetXPC

/// A dissected packet awaiting a display id (assigned on the main actor).
struct DissectedRow {
    let packet: WirePacket
    let bytes: [UInt8]
    let linkType: LinkLayerType
    let dissected: DissectedPacket
}

/// Each XPC session gets its own serial decoder and handshake state.
final class CaptureBatchReceiver: NSObject, CaptureClient, @unchecked Sendable {
    private let queue = DispatchQueue(label: "MatrixNet.capture.decode", qos: .utility)
    // XPC invokes didCapture on its own queue. Apply backpressure there, covering
    // both undecoded data and snapshots awaiting delivery to a busy main actor.
    private let pendingBatches = DispatchSemaphore(value: 4)
    private let inventory = EncryptionInventory()
    private let deliver: @MainActor @Sendable ([DissectedRow], [Int32: String], [EncryptionObservation]?) -> Void
    /// Caches full process names resolved from a PID, since the per-packet PKTAP
    /// `comm` field is capped at 16 characters by the kernel. Keyed by PID but
    /// validated by process start time, so a reused PID never serves the previous
    /// process's name.
    private var processNameCache: [Int32: (start: UInt64, name: String)] = [:]

    init(deliver: @escaping @MainActor @Sendable ([DissectedRow], [Int32: String], [EncryptionObservation]?) -> Void) {
        self.deliver = deliver
    }

    func didCapture(_ batch: Data) {
        pendingBatches.wait()
        queue.async { [self] in
            let dissector = PacketDissector()
            let rows = WirePacketBatch.decode(batch).map { packet -> DissectedRow in
                let bytes = [UInt8](packet.data)
                // pktap reports each packet's inner link type: 1 = Ethernet
                // (en*), 0 = BSD loopback/NULL (lo0), everything else (e.g. 12 =
                // raw IP on utun*) is a bare IP packet.
                let linkType: LinkLayerType = switch packet.dlt {
                case 1: .ethernet
                case 0: .nullLoopback
                default: .rawIP
                }
                // Light dissection only: the per-field tree is the costly part to
                // build for every packet (string-heavy), and it is needed solely
                // when the user selects a packet to inspect — the detail view
                // rebuilds it on demand from `bytes`. The summary, protocol path,
                // five-tuple, hostnames, JA4 and TCP segment are all still produced.
                return DissectedRow(
                    packet: packet,
                    bytes: bytes,
                    linkType: linkType,
                    dissected: dissector.dissect(bytes, linkType: linkType, detailed: false)
                )
            }
            let names = batchNames(for: rows)
            let previous = inventory.revision
            for row in rows {
                inventory.observe(
                    row.dissected,
                    bytes: row.bytes,
                    direction: row.packet.captureDirection,
                    interface: row.packet.interfaceName,
                    app: names[row.packet.pid] ?? row.packet.processName,
                    pid: row.packet.pid,
                    timestamp: row.packet.timestamp
                )
            }
            let observations = inventory.revision != previous ? inventory.observations : nil
            DispatchQueue.main.async { [deliver, pendingBatches] in
                defer { pendingBatches.signal() }
                deliver(rows, names, observations)
            }
        }
    }

    /// One name lookup per distinct PID in the batch (see `append`).
    private func batchNames(for rows: [DissectedRow]) -> [Int32: String] {
        var names: [Int32: String] = [:]
        for row in rows where row.packet.pid > 0 && names[row.packet.pid] == nil {
            names[row.packet.pid] = fullProcessName(pid: row.packet.pid, fallback: row.packet.processName)
        }
        return names
    }

    /// Resolves a process's full name from its PID via `proc_pidpath` (cached),
    /// because PKTAP's per-packet `comm` field is truncated to 16 characters. Uses
    /// the same display-name derivation as connections for consistency; falls back
    /// to the truncated `comm` when the path can't be read (e.g. another user).
    private func fullProcessName(pid: Int32, fallback: String) -> String {
        guard pid > 0 else { return fallback }
        let start = Self.processStartTime(pid)
        if let cached = processNameCache[pid], cached.start == start {
            return cached.name
        }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0,
              let path = String(bytes: buffer.prefix(Int(length)), encoding: .utf8),
              !path.isEmpty else { return fallback }
        let name = AppIdentity(pid: pid, executablePath: path).displayName
        processNameCache[pid] = (start, name)
        return name
    }

    /// Process start time in seconds since the epoch via libproc, or 0 if it can't
    /// be read. Pairs with the PID in `processNameCache` so a reused PID misses.
    private static func processStartTime(_ pid: Int32) -> UInt64 {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let read = withUnsafeMutablePointer(to: &info) {
            proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, $0, size)
        }
        return read == size ? UInt64(info.pbi_start_tvsec) : 0
    }
}

extension WirePacket {
    var captureDirection: TrafficDirection {
        switch direction {
        case 1: .outbound
        case 2: .inbound
        default: .unknown
        }
    }
}
