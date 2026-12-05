import MatrixNetModel

/// Identifies TCP generations from the handshake visible on either side of a socket pair.
struct TCPEncryptionLifetime {
    private struct Opening {
        let outbound: Bool
        let segment: TCPSegment

        func matches(_ other: TCPSegment, outbound: Bool) -> Bool {
            self.outbound == outbound && segment.sequence == other.sequence
        }

        func acknowledges(_ client: TCPSegment) -> Bool {
            // TCP Fast Open permits the SYN+ACK to acknowledge bytes carried by the SYN.
            segment.acknowledgement &- (client.sequence &+ 1) <= UInt32(clamping: client.payloadLength)
        }
    }

    private var client: Opening?
    private var server: Opening?
    private var observed = false
    private var closed = false
    private var sawPayload = false

    func isNew(_ segment: TCPSegment, outbound: Bool) -> Bool {
        guard segment.flags.contains(.syn) else { return false }
        if segment.flags.contains(.ack) {
            if let server {
                return !server.matches(segment, outbound: outbound) ||
                    server.segment.acknowledgement != segment.acknowledgement
            }
            if closed {
                return true
            }
            if let client {
                let reply = Opening(outbound: outbound, segment: segment)
                return client.outbound == outbound || (sawPayload && !reply.acknowledges(client.segment))
            }
            return observed
        }
        if closed {
            return true
        }
        if let client {
            return !client.matches(segment, outbound: outbound)
        }
        if let server {
            return server.outbound == outbound || !server.acknowledges(segment)
        }
        return observed
    }

    mutating func record(_ segment: TCPSegment, outbound: Bool) {
        observed = true
        if !segment.flags.isDisjoint(with: [.rst, .fin]) {
            closed = true
        }
        guard segment.flags.contains(.syn) else {
            if segment.payloadLength > 0 {
                sawPayload = true
            }
            return
        }
        let opening = Opening(outbound: outbound, segment: segment)
        if segment.flags.contains(.ack) {
            if let client, !opening.acknowledges(client.segment) {
                return
            }
            server = opening
        } else {
            client = opening
        }
    }
}
