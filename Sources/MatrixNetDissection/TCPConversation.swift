/// Reassembles both directions of one TCP flow into contiguous cleartext byte
/// streams, so the UI can "Follow Stream" — read the client↔server dialogue the
/// way Wireshark does. Each direction uses an independent `StreamReassembler`,
/// so out-of-order, duplicated, and overlapping segments are handled correctly.
///
/// "Outbound" means local→remote (the monitored host is treated as the client),
/// which matches how MatrixNet attributes captured packets by direction.
public struct TCPConversation {
    /// One captured TCP segment's payload with its direction and sequence number.
    public struct Segment {
        public let outbound: Bool
        public let sequence: UInt32
        public let payload: [UInt8]

        public init(outbound: Bool, sequence: UInt32, payload: [UInt8]) {
            self.outbound = outbound
            self.sequence = sequence
            self.payload = payload
        }
    }

    /// Contiguous local→remote bytes, up to the first gap.
    public let outbound: [UInt8]
    /// Contiguous remote→local bytes, up to the first gap.
    public let inbound: [UInt8]
    /// Whether either direction is missing data before its assembled end.
    public let hasGaps: Bool

    public init(segments: [Segment], maxBufferedBytes: Int = 4_194_304) {
        var out = StreamReassembler(maxBufferedBytes: maxBufferedBytes)
        var incoming = StreamReassembler(maxBufferedBytes: maxBufferedBytes)
        for segment in segments {
            if segment.outbound {
                out.add(sequenceNumber: segment.sequence, payload: segment.payload)
            } else {
                incoming.add(sequenceNumber: segment.sequence, payload: segment.payload)
            }
        }
        outbound = out.bytes
        inbound = incoming.bytes
        hasGaps = out.hasGaps || incoming.hasGaps
    }

    /// Whether neither direction produced any bytes.
    public var isEmpty: Bool {
        outbound.isEmpty && inbound.isEmpty
    }
}
