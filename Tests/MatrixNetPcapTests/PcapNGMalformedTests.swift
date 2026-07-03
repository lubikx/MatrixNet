import Testing
@testable import MatrixNetPcap

/// Forged/truncated block handling: a block whose declared length is too short
/// for its own type, or whose captured length reaches past its block, must never
/// fabricate records from a neighbouring block's bytes.
@Suite("pcapng malformed blocks")
struct PcapNGMalformedTests {
    private func le32(_ value: UInt32) -> [UInt8] {
        [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF)]
    }

    /// A minimal little-endian Section Header Block (no interface block).
    private func sectionHeader() -> [UInt8] {
        le32(0x0A0D_0D0A) + le32(28) + le32(0x1A2B_3C4D)
            + le32(1) // major 1, minor 0
            + le32(0xFFFF_FFFF) + le32(0xFFFF_FFFF) // section length -1
            + le32(28)
    }

    @Test("an EPB shorter than its 32-byte minimum is skipped, not parsed from neighbouring bytes")
    func undersizedEnhancedPacketBlock() throws {
        let writer = PcapNGWriter(linkType: PcapLinkType.ethernet)
        var bytes = writer.header()
        // Forged EPB: declares blockLength 24, too short to hold the fixed
        // timestamp/length fields (needs ≥ 32). Its "fields" would be read from
        // the genuine block that follows.
        bytes += le32(6) + le32(24) + le32(0) + le32(0) + le32(0) + le32(24)
        bytes += writer.packet(CapturedRecord(timestampMicros: 7, originalLength: 2, data: [1, 2]))

        let result = try #require(PcapNGReader.read(bytes))
        #expect(result.records.count == 1)
        #expect(result.records.first?.timestampMicros == 7)
        #expect(result.records.first?.data == [1, 2])
    }

    @Test("an EPB whose captured length reaches past its own block is rejected")
    func capturedLengthCrossingBlockBoundary() throws {
        let writer = PcapNGWriter(linkType: PcapLinkType.ethernet)
        var bytes = writer.header()
        // Structurally valid 32-byte EPB (room for zero data bytes) that lies:
        // capturedLength 8 would swallow the next block's header as packet data.
        bytes += le32(6) + le32(32) + le32(0) // type, length, interface
            + le32(0) + le32(9) // timestamp high/low
            + le32(8) // capturedLength — past this block's end
            + le32(8) // originalLength
            + le32(32) // trailing length
        bytes += writer.packet(CapturedRecord(timestampMicros: 7, originalLength: 2, data: [1, 2]))

        let result = try #require(PcapNGReader.read(bytes))
        #expect(result.records.count == 1)
        #expect(result.records.first?.timestampMicros == 7)
    }

    @Test("an IDB shorter than its 20-byte minimum never yields a link type")
    func undersizedInterfaceDescriptionBlock() {
        // SHB + a 12-byte forged IDB (type, length, trailing length only): the
        // old reader read the trailing length field as the link type.
        var bytes = sectionHeader()
        bytes += le32(1) + le32(12) + le32(12)
        bytes += le32(6) + le32(32) + le32(0)
            + le32(0) + le32(9) + le32(0) + le32(0) + le32(32)

        #expect(PcapNGReader.read(bytes) == nil)
    }
}
