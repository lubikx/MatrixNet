import MatrixNetModel
import Testing
@testable import MatrixNetDissection

@Suite("TCP encryption lifetime evidence")
struct TCPEncryptionLifetimeTests {
    private let hello = hex("""
    16 0303 002a 02 000026 0303
    a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928
    00 c030 00
    """)

    private func segment(_ flags: TCPFlags, _ seq: UInt32, _ ack: UInt32 = 0, bytes: Int = 0) -> TCPSegment {
        TCPSegment(flags: flags, sequence: seq, acknowledgement: ack, payloadLength: bytes)
    }

    @Test func serverSYNLocatesNewGenerationEvenIfClientSYNWasLost() {
        var life = TCPEncryptionLifetime()
        let first = segment([.syn, .ack], 456, 124)
        #expect(!life.isNew(first, outbound: false))
        life.record(first, outbound: false)
        #expect(!life.isNew(first, outbound: false))
        #expect(!life.isNew(segment(.syn, 123), outbound: true))
        #expect(life.isNew(segment([.syn, .ack], 789, 901), outbound: false))
        life.record(segment(.rst, 490), outbound: false)
        #expect(life.isNew(segment([.syn, .ack], 789, 901), outbound: false))
    }

    @Test func clientPayloadNeverSuppliesServerSelection() {
        var state = TCPEncryptionHandshake()
        _ = state.observe(segment(.syn, 42), payload: [], outbound: false)
        let result = state.observe(segment(.ack, 43), payload: hello[...], outbound: false)
        #expect(result == nil)
    }

    @Test func freshSYNACKAfterEstablishedDataSplitsGenerationWithMissingOpeningReply() {
        var life = TCPEncryptionLifetime()
        life.record(segment(.syn, 42), outbound: true)
        let next = segment([.syn, .ack], 800, 900)
        #expect(!life.isNew(next, outbound: false))
        life.record(segment(.ack, 70, 43, bytes: 15), outbound: false)
        #expect(life.isNew(next, outbound: false))
    }

    @Test func staleServerBytesBeforeSYNACKCannotSupplySelection() {
        var state = TCPEncryptionHandshake()
        _ = state.observe(segment(.syn, .max - 1), payload: [], outbound: true)
        _ = state.observe(segment([.syn, .ack], 500, 101), payload: [], outbound: false)
        let stale = state.observe(segment(.ack, 501, 101), payload: hello[...], outbound: false)
        #expect(stale == nil)
        _ = state.observe(segment(.ack, .max, 0, bytes: 3), payload: [22, 3, 3], outbound: true)
        let valid = state.observe(segment(.ack, 1000, 2), payload: hello[...], outbound: false)
        #expect(valid?.clientCipher == "AES-256-GCM")
    }

    @Test func conflictingRetransmissionWithoutCompletedEvidenceStaysUnknown() {
        var state = TCPEncryptionHandshake()
        _ = state.observe(segment(.syn, 50), payload: [], outbound: true)
        _ = state.observe(segment([.syn, .ack], 999, 51), payload: [], outbound: false)
        _ = state.observe(segment(.ack, 1010, 51), payload: hello[10 ..< 20], outbound: false)
        var conflict = Array(hello[10 ..< 20])
        conflict[3] ^= 0xFF
        _ = state.observe(segment(.ack, 1010, 51), payload: conflict[...], outbound: false)
        let result = state.observe(segment(.ack, 1000, 51), payload: hello[...], outbound: false)
        #expect(result == nil)
    }

    @Test func standaloneServerHelloStillWorksDuringMidstreamCapture() {
        var state = TCPEncryptionHandshake()
        let result = state.observe(segment(.ack, 11000), payload: hello[...], outbound: true)
        #expect(result?.clientCipher == "AES-256-GCM")
    }
}
