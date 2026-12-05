import MatrixNetModel

/// A short-lived pair of TCP prefixes. The SYN establishes the SSH client role;
/// a TLS ServerHello identifies itself even when the SYN was missed.
struct TCPEncryptionHandshake {
    private struct Prefix {
        static let limit = 32768
        private var base: UInt32?
        private(set) var anchored = false
        private(set) var discarded = false
        private(set) var conflict = false
        private var bytes: [UInt8?] = []
        private var end = 0

        mutating func anchor(_ start: UInt32) {
            if base != start {
                self = Prefix()
            }
            base = start
            anchored = true
        }

        mutating func add(_ payload: ArraySlice<UInt8>, at sequence: UInt32, client: Bool) {
            guard !conflict, !discarded else { return }
            if base == nil {
                base = sequence
            }
            var offset = Int(Int32(bitPattern: sequence &- (base ?? sequence)))
            guard abs(offset) < Self.limit else { return }
            if offset < 0 {
                guard !anchored else { return }
                bytes = Array(repeating: nil, count: -offset) + bytes.prefix(Self.limit + offset)
                base = sequence
                end = 0
                offset = 0
            }
            // Only a protocol-identification line can start an SSH client's stream.
            // TLS and other client application bytes are unnecessary for this inventory.
            if client, anchored, offset == 0, !payload.starts(with: "SSH-".utf8.prefix(payload.count)) {
                discarded = true
                bytes.removeAll()
                end = 0
                return
            }
            let slice = payload.prefix(Self.limit - offset)
            let growth = offset + slice.count - bytes.count
            if growth > 0 {
                bytes += Array(repeating: nil, count: growth)
            }
            for (index, byte) in slice.enumerated() {
                if let old = bytes[offset + index], old != byte {
                    conflict = true
                    return
                }
                bytes[offset + index] = byte
            }
            while end < bytes.count, bytes[end] != nil {
                end += 1
            }
        }

        var contiguous: [UInt8] {
            conflict ? [] : bytes.prefix(end).compactMap(\.self)
        }

        var beginsServerHello: Bool {
            end >= 6 && bytes[0] == 22 && bytes[1] == 3 && bytes[5] == 2
        }

        var beginsSSH: Bool {
            end >= 4 && bytes.prefix(4).elementsEqual("SSH-".utf8, by: { $0 == $1 })
        }
    }

    private var local = Prefix()
    private var remote = Prefix()
    private var localIsClient: Bool?
    private var clientStart: UInt32?
    private var clientSpan: UInt32 = 0
    private var payloadPackets = 0
    var exhausted: Bool {
        payloadPackets >= 80 || local.conflict || remote.conflict
    }

    mutating func observe(_ tcp: TCPSegment, payload: ArraySlice<UInt8>, outbound: Bool) -> CipherNegotiation? {
        let syn = tcp.flags.contains(.syn)
        let seq = tcp.sequence &+ (syn ? 1 : 0)
        if syn {
            let synACK = tcp.flags.contains(.ack)
            if synACK, !acknowledgesClient(tcp) {
                return nil
            }
            localIsClient = outbound != synACK
            if !synACK {
                clientStart = seq
            }
            if outbound {
                local.anchor(seq)
            } else {
                remote.anchor(seq)
            }
        }
        guard !payload.isEmpty, !exhausted else { return nil }
        let isClient = localIsClient == outbound
        if isClient, let clientStart {
            let offset = seq &- clientStart
            if offset < Prefix.limit {
                clientSpan = max(clientSpan, offset + UInt32(min(payload.count, Prefix.limit)))
            }
        } else if localIsClient != nil, !(outbound ? local.anchored : remote.anchored), !acknowledgesClient(tcp) {
            return nil
        }
        payloadPackets += 1
        if outbound {
            local.add(payload, at: seq, client: isClient)
        } else {
            remote.add(payload, at: seq, client: isClient)
        }
        let current = outbound ? local : remote
        if !isClient, current.beginsServerHello, let tls = TLSNegotiation.read(current.contiguous) {
            return tls
        }
        guard let localIsClient else { return nil }
        let client = localIsClient ? local : remote
        guard client.beginsSSH else { return nil }
        let server = localIsClient ? remote : local
        return SSHNegotiation.read(client: client.contiguous, server: server.contiguous)
    }

    private func acknowledgesClient(_ segment: TCPSegment) -> Bool {
        guard let clientStart else { return true }
        return segment.flags.contains(.ack) && segment.acknowledgement &- clientStart <= clientSpan
    }
}
