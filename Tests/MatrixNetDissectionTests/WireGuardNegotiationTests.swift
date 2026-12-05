import MatrixNetModel
import Testing
@testable import MatrixNetDissection

struct WireGuardNegotiationTests {
    private let local = Endpoint(address: .v4(1), port: 40000)
    private let peer = Endpoint(address: .v4(2), port: 40001)

    private func send(
        _ inventory: EncryptionInventory,
        initiation: Bool,
        index: UInt8,
        outbound: Bool,
        time: Double
    ) {
        let tuple = FiveTuple(proto: .udp, source: outbound ? local : peer, destination: outbound ? peer : local)
        var bytes = [UInt8](repeating: 0, count: initiation ? 148 : 92)
        bytes[0] = initiation ? 1 : 2
        bytes[initiation ? 4 : 8] = index
        let packet = DissectedPacket(layers: [], fiveTuple: tuple, summary: "", applicationPayload: bytes)
        inventory.observe(
            packet,
            direction: outbound ? .outbound : .inbound,
            interface: "en0",
            app: "VPN",
            timestamp: time
        )
    }

    @Test func reorderedHandshakeCompletes() {
        let inventory = EncryptionInventory()
        send(inventory, initiation: false, index: 12, outbound: false, time: 2)
        send(inventory, initiation: true, index: 12, outbound: true, time: 1)
        #expect(inventory.observations.first?.negotiation?.protocolName == "WireGuard")
    }

    @Test func simultaneousInitiationsRetainBothDirections() {
        let inventory = EncryptionInventory()
        send(inventory, initiation: true, index: 12, outbound: true, time: 1)
        send(inventory, initiation: true, index: 13, outbound: false, time: 2)
        send(inventory, initiation: false, index: 12, outbound: false, time: 3)
        #expect(inventory.observations.first?.negotiation?.protocolName == "WireGuard")
    }

    @Test func staleHandshakeDoesNotEstablishCipher() {
        let inventory = EncryptionInventory()
        send(inventory, initiation: true, index: 12, outbound: true, time: 1)
        send(inventory, initiation: false, index: 12, outbound: false, time: 46)
        #expect(inventory.observations.first?.negotiation == nil)
    }

    @Test func olderDuplicateDoesNotAgeTheRecentInitiation() {
        let inventory = EncryptionInventory()
        send(inventory, initiation: true, index: 12, outbound: true, time: 25)
        send(inventory, initiation: true, index: 12, outbound: true, time: 5)
        send(inventory, initiation: false, index: 12, outbound: false, time: 50)
        #expect(inventory.observations.first?.negotiation?.protocolName == "WireGuard")
    }

    @Test func lateOldInitiationCannotMatchFreshResponse() {
        let inventory = EncryptionInventory()
        send(inventory, initiation: false, index: 12, outbound: false, time: 46)
        send(inventory, initiation: true, index: 12, outbound: true, time: 1)
        #expect(inventory.observations.first?.negotiation == nil)
    }

    @Test func evictedPendingResponseCannotCompleteHandshake() {
        let inventory = EncryptionInventory()
        for index: UInt8 in 1 ... 24 {
            send(inventory, initiation: false, index: index, outbound: false, time: 1)
        }
        send(inventory, initiation: true, index: 1, outbound: true, time: 2)
        #expect(inventory.observations.first?.negotiation == nil)
        send(inventory, initiation: true, index: 24, outbound: true, time: 2)
        #expect(inventory.observations.first?.negotiation?.protocolName == "WireGuard")
    }
}
