import MatrixNetModel
import Testing
@testable import MatrixNetDissection

/// Feed actual raw-IP framing through exactly the lightweight path used by PKTAP.
@Suite("Encryption capture replay")
struct EncryptionCaptureReplayTests {
    let serverHello = hex("""
    16 0303 005a 02 000056 0303
    a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928
    00 1301 00 002e 0033 0024 001d 0020
    c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f
    002b 0002 0304
    """) // RFC 8448, §3

    func send(
        _ inventory: EncryptionInventory,
        seq: UInt32,
        flags: UInt8 = 0x10,
        payload: [UInt8] = [],
        fromPeer: Bool = true,
        localPort: UInt16 = 50000,
        time: Double = 1
    ) {
        let clientIP: [UInt8] = [192, 0, 2, 1]
        let serverIP: [UInt8] = [192, 0, 2, 2]
        func word(_ value: UInt16) -> [UInt8] {
            [UInt8(value >> 8), UInt8(truncatingIfNeeded: value)]
        }
        var frame: [UInt8] = [0x45, 0] + word(UInt16(40 + payload.count)) + [0, 0, 0x40, 0, 64, 6, 0, 0]
        frame += fromPeer ? serverIP + clientIP : clientIP + serverIP
        frame += fromPeer ? word(9443) + word(localPort) : word(localPort) + word(9443)
        frame += word(UInt16(seq >> 16)) + word(UInt16(truncatingIfNeeded: seq))
        frame += [0, 0, 0, fromPeer ? 101 : 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0]
        frame += payload
        frame += [0xFF, 0xFF] // outside the declared IP length
        let packet = PacketDissector().dissect(frame, linkType: .rawIP, detailed: false)
        #expect(packet.applicationPayload == nil)
        inventory.observe(
            packet,
            bytes: frame,
            direction: fromPeer ? .inbound : .outbound,
            interface: "utun4",
            app: "Terminal",
            timestamp: time
        )
    }

    @Test func reorderedTLSWithRetransmissionStaysOnItsOwnSocket() throws {
        let inventory = EncryptionInventory()
        send(inventory, seq: 100, flags: 2, fromPeer: false)
        send(inventory, seq: 100, flags: 2, fromPeer: false, localPort: 50001)
        send(inventory, seq: .max, flags: 0x12)
        let tail = Array(serverHello.dropFirst(20))
        send(inventory, seq: 20, payload: tail)
        send(inventory, seq: 20, payload: tail)
        send(inventory, seq: 21, payload: Array(serverHello.prefix(20)), localPort: 50001)
        #expect(inventory.observations.allSatisfy { $0.negotiation == nil })
        send(inventory, seq: 0, payload: Array(serverHello.prefix(20)))
        #expect(inventory.observations.count == 2)
        let result = try #require(inventory.observations.first?.negotiation)
        #expect(result.clientCipher == "AES-128-GCM")
        #expect(result.keyExchange == "X25519")
        #expect(inventory.observations.last?.negotiation == nil)
    }

    @Test func newTCPGenerationDoesNotInheritEvidence() {
        let inventory = EncryptionInventory()
        send(inventory, seq: 100, flags: 2, fromPeer: false)
        send(inventory, seq: 100, flags: 2, fromPeer: false)
        send(inventory, seq: 500, payload: serverHello)
        send(inventory, seq: 600, flags: 1)
        send(inventory, seq: 200, flags: 2, fromPeer: false)
        #expect(inventory.observations.count == 2)
        #expect(inventory.observations.first?.negotiation?.protocolName == "TLS 1.3")
        #expect(inventory.observations.last?.negotiation == nil)
        #expect(inventory.observations.first?.id != inventory.observations.last?.id)
    }

    @Test func retentionAndTimeBudgetAreBounded() {
        let inventory = EncryptionInventory(capacity: 2)
        for port: UInt16 in [50000, 50001, 50002] {
            send(inventory, seq: 100, flags: 2, fromPeer: false, localPort: port)
        }
        send(inventory, seq: 123, payload: serverHello, localPort: 50002, time: 61)
        #expect(inventory.observations.count == 2)
        #expect(inventory.observations.allSatisfy { $0.negotiation == nil })
        let revision = inventory.revision
        send(inventory, seq: 125, localPort: 50002, time: 62)
        #expect(inventory.revision == revision)
    }
}
