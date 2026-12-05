import MatrixNetModel
import Testing
@testable import MatrixNetDissection

@Suite("Encryption capture inventory")
struct EncryptionInventoryTests {
    let local = Endpoint(address: .v4(0xC000_0201), port: 52001)
    let peer = Endpoint(address: .v4(0xC000_0202), port: 41641)

    func packet(_ bytes: [UInt8], outbound: Bool = true, other: Endpoint? = nil) -> DissectedPacket {
        let remote = other ?? peer
        let tuple = FiveTuple(proto: .udp, source: outbound ? local : remote, destination: outbound ? remote : local)
        return DissectedPacket(layers: [], fiveTuple: tuple, summary: "", applicationPayload: bytes)
    }

    func datagram(_ kind: UInt8, _ sender: UInt8, _ receiver: UInt8 = 0) -> [UInt8] {
        var data = [UInt8](repeating: 0xA1, count: kind == 1 ? 148 : 92)
        data.replaceSubrange(0 ..< 8, with: [kind, 0, 0, 0, sender, 0, 0, 0])
        if kind == 2 {
            data.replaceSubrange(8 ..< 12, with: [receiver, 0, 0, 0])
        }
        return data
    }

    @Test func wireGuardRequiresMatchingReceiverOnSameInterfaceAndFlow() {
        let inventory = EncryptionInventory()
        func observe(_ data: [UInt8], outbound: Bool, interface: String, other: Endpoint? = nil) {
            inventory.observe(
                packet(data, outbound: outbound, other: other),
                direction: outbound ? .outbound : .inbound,
                interface: interface,
                app: "Tailscale",
                timestamp: 1
            )
        }
        observe(datagram(1, 42), outbound: true, interface: "en0")
        observe(datagram(2, 55, 42), outbound: false, interface: "en1")
        observe(datagram(2, 55, 42), outbound: false, interface: "en0", other: local)
        observe(datagram(2, 55, 41), outbound: false, interface: "en0")
        observe(datagram(2, 55, 42), outbound: true, interface: "en0")
        #expect(inventory.observations.allSatisfy { $0.negotiation == nil })
        observe(datagram(2, 55, 42), outbound: false, interface: "en0")
        let known = inventory.observations.filter { $0.negotiation != nil }
        #expect(known.count == 1)
        #expect(known.first?.negotiation?.clientCipher == "ChaCha20-Poly1305")
        #expect(known.first?.endpoint == peer)
    }

    @Test func incompleteFramesAndUnattributedDirectionsCannotEstablishCipher() {
        let inventory = EncryptionInventory()
        inventory.observe(
            packet(datagram(1, 42)),
            direction: .unknown,
            interface: "en0",
            app: "Tailscale",
            timestamp: 1
        )
        #expect(inventory.observations.isEmpty)
        for bytes in [Array(datagram(1, 42).dropLast()), [4, 0, 0, 0], Array(repeating: 0, count: 148)] {
            inventory.observe(packet(bytes), direction: .outbound, interface: "en0", app: "Tailscale", timestamp: 1)
        }
        #expect(inventory.observations.count == 1)
        #expect(inventory.observations.first?.negotiation == nil)
    }

    @Test func socketOwnershipChangeCannotCarryTunnelEvidenceIntoAnotherApp() {
        let inventory = EncryptionInventory()
        inventory.observe(
            packet(datagram(1, 42)),
            direction: .outbound,
            interface: "en0",
            app: "First",
            pid: 7,
            timestamp: 1
        )
        inventory.observe(
            packet(datagram(2, 55, 42), outbound: false),
            direction: .inbound,
            interface: "en0",
            app: "Second",
            pid: 8,
            timestamp: 2
        )
        #expect(inventory.observations.count == 2)
        #expect(inventory.observations.allSatisfy { $0.negotiation == nil })
    }

    @Test func incompleteUDPAndIPFragmentsDoNotSupplyHandshakeBytes() {
        let payload = datagram(1, 42)
        func dissect(length: UInt8, fragment: UInt8) -> DissectedPacket {
            var raw: [UInt8] = [0x45, 0, 0, 176, 0, 4, fragment, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]
            raw += [0xA2, 0xA9, 0xA2, 0xA9, 0, length, 0, 0]
            raw += payload
            return PacketDissector().dissect(raw, linkType: .rawIP, detailed: false)
        }
        #expect(dissect(length: 156, fragment: 0).transportPayloadRange == 28 ..< 176)
        #expect(dissect(length: 208, fragment: 0).transportPayloadRange == nil)
        #expect(dissect(length: 156, fragment: 0x20).fiveTuple == nil)
        #expect(dissect(length: 156, fragment: 0x01).fiveTuple == nil)
    }

    @Test func lateQUICPacketsOnSharedSocketReturnToTheirOwnHandshake() {
        let inventory = EncryptionInventory()
        let first = hexBytes(QUICTestVectors.appendixAProtectedClientInitial)
        let second = hex("""
        c20000000108a15f719c65a5b217000028a8ab675542e31647b77c0dc9c90cba
        4b34ea539d14d807f3b9254dd2969c074e7aa4e78f57011d3d
        """)
        for bytes in [first, second, first] {
            inventory.observe(packet(bytes), direction: .outbound, interface: "en0", app: "Browser", timestamp: 1)
        }
        #expect(inventory.observations.count == 2)
        let response = hex("""
        cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f 58891850ab bdca3d20398c276456cbc421
        58407dd074ee
        """)
        inventory.observe(
            packet(response, outbound: false),
            direction: .inbound,
            interface: "en0",
            app: "Browser",
            timestamp: 2
        )
        #expect(inventory.observations.first?.negotiation?.protocolName == "QUIC v1 / TLS 1.3")
        #expect(inventory.observations.last?.negotiation == nil)
    }
}
