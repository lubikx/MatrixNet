import Foundation
import MatrixNetModel

/// Session-local, bounded inventory. Its caller owns one instance per capture
/// and serializes access in packet delivery order.
public final class EncryptionInventory {
    public static let defaultCapacity = 512
    private struct Key: Hashable {
        let flow: FlowKey
        let local: Endpoint
        let interface: String
    }

    private final class Entry {
        let key: Key
        let started: Double
        var lastSeen: Double
        var observation: EncryptionObservation
        var ownerPID: Int32 = 0
        var lifetime = TCPEncryptionLifetime()
        var tcp: TCPEncryptionHandshake?
        var wireGuard = WireGuardNegotiation()
        var quic = QUICNegotiation()

        init(key: Key, tuple: FiveTuple, peer: Endpoint, app: String, timestamp: Double) {
            self.key = key
            started = timestamp
            lastSeen = timestamp
            observation = EncryptionObservation(appName: app, endpoint: peer, interfaceName: key.interface)
            if tuple.proto == .tcp {
                tcp = TCPEncryptionHandshake()
            }
        }

        func needsNewLifetime(
            _ packet: DissectedPacket,
            pid: Int32,
            source: Endpoint,
            payload: ArraySlice<UInt8>,
            at time: Double
        ) -> Bool {
            if ownerPID > 0, pid > 0, ownerPID != pid {
                return true
            }
            if let segment = packet.tcpSegment {
                return lifetime.isNew(segment, outbound: source == key.local)
            }
            return time - lastSeen > 60 || quic.isNewClientInitial(payload, source: source)
        }
    }

    private let capacity: Int
    private var entries: [Entry] = []
    private var current: [Key: Entry] = [:]
    private var oldest = 0
    public private(set) var revision: UInt64 = 0
    public var observations: [EncryptionObservation] {
        entries.map(\.observation)
    }

    public init(capacity: Int = EncryptionInventory.defaultCapacity) {
        self.capacity = max(1, capacity)
    }

    /// Unknown direction cannot establish which endpoint belongs to the Mac.
    public func observe(
        _ packet: DissectedPacket,
        bytes: [UInt8] = [],
        direction: TrafficDirection,
        interface: String,
        app: String,
        pid: Int32 = 0,
        timestamp: Double
    ) {
        guard timestamp.isFinite, let tuple = packet.fiveTuple, [.tcp, .udp].contains(tuple.proto),
              direction != .unknown else { return }
        let outbound = direction == .outbound
        let peer = outbound ? tuple.destination : tuple.source
        let key = Key(flow: tuple.flowKey, local: outbound ? tuple.source : tuple.destination, interface: interface)
        let payload = packet.transportBytes(in: bytes)
        let entry: Entry
        if tuple.proto == .udp,
           let older = retainedQUIC(key: key, source: tuple.source, pid: pid, payload: payload, timestamp: timestamp) {
            entry = older
        } else if let existing = current[key],
                  !existing.needsNewLifetime(packet, pid: pid, source: tuple.source, payload: payload, at: timestamp) {
            entry = existing
        } else {
            entry = Entry(key: key, tuple: tuple, peer: peer, app: app, timestamp: timestamp)
            insert(entry)
        }
        entry.lastSeen = max(entry.lastSeen, timestamp)
        if entry.observation.appName.isEmpty || (entry.ownerPID <= 0 && pid > 0),
           !app.isEmpty, app != entry.observation.appName {
            entry.observation.appName = app
            revision &+= 1
        }
        if pid > 0 {
            entry.ownerPID = pid
        }
        if entry.observation.hostname == nil, let hostname = packet.hostnames.first(where: { $0.ip == peer.address }),
           packet.highestProtocol == "TLS" || packet.highestProtocol == "QUIC" {
            entry.observation.hostname = hostname.name
            revision &+= 1
        }
        if let tcp = packet.tcpSegment {
            entry.lifetime.record(tcp, outbound: outbound)
        }
        guard entry.observation.negotiation == nil else { return }
        let result = negotiate(packet, entry: entry, payload: payload, source: tuple.source, timestamp: timestamp)
        if let result {
            entry.observation.negotiation = result
            entry.tcp = nil
            revision &+= 1
        }
    }

    private func negotiate(
        _ packet: DissectedPacket,
        entry: Entry,
        payload: ArraySlice<UInt8>,
        source: Endpoint,
        timestamp: Double
    ) -> CipherNegotiation? {
        if let segment = packet.tcpSegment {
            if entry.lastSeen - entry.started > 30 || entry.tcp?.exhausted == true {
                entry.tcp = nil
            }
            return entry.tcp?.observe(segment, payload: payload, outbound: source == entry.key.local)
        }
        if let wireGuard = entry.wireGuard.observe(payload, source: source, timestamp: timestamp) {
            return wireGuard
        }
        guard let first = payload.first, first & 0xF0 == 0xC0 else { return nil }
        return entry.quic.observe(Array(payload), source: source)
    }

    /// Only Initial packets need this lookup. Data datagrams stay on the O(1) flow path.
    private func retainedQUIC(
        key: Key,
        source: Endpoint,
        pid: Int32,
        payload: ArraySlice<UInt8>,
        timestamp: Double
    ) -> Entry? {
        guard let first = payload.first, first & 0xF0 == 0xC0, let active = current[key] else { return nil }
        let data = Array(payload)
        guard let header = QUICInitial.parse(data), header.version == 1 else { return nil }
        return entries.first {
            $0 !== active && $0.key == key && timestamp - $0.lastSeen <= 60 &&
                (pid <= 0 || $0.ownerPID <= 0 || $0.ownerPID == pid) &&
                $0.quic.owns(header, packet: data, source: source)
        }
    }

    private func insert(_ entry: Entry) {
        if entries.count < capacity {
            entries.append(entry)
        } else {
            let evicted = entries[oldest]
            if current[evicted.key] === evicted {
                current[evicted.key] = nil
            }
            entries[oldest] = entry
            oldest = (oldest + 1) % capacity
        }
        current[entry.key] = entry
        revision &+= 1
    }
}

private extension DissectedPacket {
    func transportBytes(in frame: [UInt8]) -> ArraySlice<UInt8> {
        if let range = transportPayloadRange, range.lowerBound >= 0, range.upperBound <= frame.count {
            return frame[range]
        }
        return (applicationPayload ?? [])[...]
    }
}
