import Testing
@testable import MatrixNetDissection

@Suite("StreamReassembler")
struct StreamReassemblerTests {
    @Test("concatenates in-order segments")
    func inOrder() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3])
        stream.add(sequenceNumber: 1003, payload: [4, 5])
        stream.add(sequenceNumber: 1005, payload: [6])
        #expect(stream.bytes == [1, 2, 3, 4, 5, 6])
        #expect(!stream.hasGaps)
    }

    @Test("reorders out-of-order segments")
    func outOfOrder() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1005, payload: [6])
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3])
        stream.add(sequenceNumber: 1003, payload: [4, 5])
        #expect(stream.bytes == [1, 2, 3, 4, 5, 6])
    }

    @Test("deduplicates retransmitted segments")
    func retransmission() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3])
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3])
        stream.add(sequenceNumber: 1003, payload: [4])
        #expect(stream.bytes == [1, 2, 3, 4])
    }

    @Test("merges overlapping segments without duplicating bytes")
    func overlap() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3, 4])
        stream.add(sequenceNumber: 1002, payload: [3, 4, 5, 6]) // overlaps last two
        #expect(stream.bytes == [1, 2, 3, 4, 5, 6])
    }

    @Test("stops at a gap and reports it")
    func gap() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1000, payload: [1, 2, 3])
        stream.add(sequenceNumber: 1010, payload: [9]) // gap between 1003 and 1010
        #expect(stream.bytes == [1, 2, 3])
        #expect(stream.hasGaps)
    }

    @Test("ignores empty (pure-ACK) segments")
    func emptySegments() {
        var stream = StreamReassembler()
        stream.add(sequenceNumber: 1000, payload: [])
        stream.add(sequenceNumber: 1000, payload: [1, 2])
        #expect(stream.bytes == [1, 2])
    }

    @Test("handles 32-bit sequence-number wraparound")
    func wraparound() {
        var stream = StreamReassembler()
        let base = UInt32.max - 1 // 0xFFFFFFFE
        stream.add(sequenceNumber: base, payload: [1, 2, 3]) // covers FFFFFFFE, FFFFFFFF, 00000000
        stream.add(sequenceNumber: 1, payload: [4, 5]) // continues at wrapped seq 1
        #expect(stream.bytes == [1, 2, 3, 4, 5])
        #expect(!stream.hasGaps)
    }

    @Test("buffered bytes are capped so a hostile stream cannot balloon memory")
    func capsBufferedBytes() {
        var stream = StreamReassembler(maxBufferedBytes: 10)
        stream.add(sequenceNumber: 0, payload: Array(repeating: 1, count: 8))
        #expect(!stream.hasGaps)
        // Would exceed the cap: dropped, and the stream is flagged incomplete so
        // Follow Stream can warn instead of silently truncating.
        stream.add(sequenceNumber: 100, payload: Array(repeating: 2, count: 8))
        #expect(stream.bytes.count == 8)
        #expect(stream.hasGaps)
        // Still accepts what fits.
        stream.add(sequenceNumber: 8, payload: [9, 9])
        #expect(stream.bytes.count == 10)
    }

    @Test("replacing a segment with a longer payload respects the cap by its growth")
    func capCountsReplacementGrowth() {
        var stream = StreamReassembler(maxBufferedBytes: 10)
        stream.add(sequenceNumber: 0, payload: [1, 2, 3, 4, 5, 6, 7, 8])
        // Same sequence, longer payload: grows by 2 -> exactly at the cap.
        stream.add(sequenceNumber: 0, payload: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
        #expect(stream.bytes.count == 10)
    }
}
