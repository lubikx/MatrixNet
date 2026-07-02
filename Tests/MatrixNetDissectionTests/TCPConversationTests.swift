import Foundation
import MatrixNetModel
import Testing
@testable import MatrixNetDissection

@Suite("TCPConversation")
struct TCPConversationTests {
    private func segment(_ outbound: Bool, _ sequence: UInt32, _ text: String) -> TCPConversation.Segment {
        TCPConversation.Segment(outbound: outbound, sequence: sequence, payload: Array(text.utf8))
    }

    @Test("reassembles each direction independently and in order")
    func bothDirections() {
        let conversation = TCPConversation(segments: [
            segment(true, 100, "GET / "),
            segment(false, 5000, "HTTP/1.1 200 OK\r\n"),
            segment(true, 106, "HTTP/1.1\r\n"),
            segment(false, 5017, "Content-Length: 2\r\n\r\nhi")
        ])
        #expect((String(bytes: conversation.outbound, encoding: .utf8) ?? "") == "GET / HTTP/1.1\r\n")
        #expect(
            (String(bytes: conversation.inbound, encoding: .utf8) ?? "")
                == "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
        )
        #expect(!conversation.isEmpty)
        #expect(!conversation.hasGaps)
    }

    @Test("handles out-of-order and retransmitted segments via sequence numbers")
    func reordering() {
        // "hello " and "brave " are 6 bytes each: seq 1→6, 7→12, then 13.
        let conversation = TCPConversation(segments: [
            segment(true, 13, "world"),
            segment(true, 1, "hello "),
            segment(true, 1, "hello "), // retransmit collapses
            segment(true, 7, "brave ")
        ])
        #expect((String(bytes: conversation.outbound, encoding: .utf8) ?? "") == "hello brave world")
    }

    @Test("reports a gap when a segment is missing")
    func gap() {
        let conversation = TCPConversation(segments: [
            segment(true, 1, "abc"),
            segment(true, 100, "xyz") // leaves a gap after "abc"
        ])
        #expect((String(bytes: conversation.outbound, encoding: .utf8) ?? "") == "abc")
        #expect(conversation.hasGaps)
    }

    @Test("an empty conversation is empty")
    func empty() {
        let conversation = TCPConversation(segments: [])
        #expect(conversation.isEmpty)
        #expect(conversation.outbound.isEmpty)
        #expect(conversation.inbound.isEmpty)
    }
}

@Suite("DissectedPacket application payload")
struct ApplicationPayloadTests {
    /// Builds a raw-IP TCP packet with the given payload for the carve test.
    private func tcpPacket(payload: [UInt8]) -> [UInt8] {
        var ip = [UInt8](repeating: 0, count: 20)
        ip[0] = 0x45 // IPv4, IHL 5
        let total = 20 + 20 + payload.count
        ip[2] = UInt8(total >> 8)
        ip[3] = UInt8(total & 0xFF)
        ip[9] = 6 // TCP
        ip[12] = 10
        ip[13] = 0
        ip[14] = 0
        ip[15] = 1 // src 10.0.0.1
        ip[16] = 10
        ip[17] = 0
        ip[18] = 0
        ip[19] = 2 // dst 10.0.0.2
        var tcp = [UInt8](repeating: 0, count: 20)
        tcp[0] = 0x1F
        tcp[1] = 0x90 // src port 8080
        tcp[2] = 0x00
        tcp[3] = 0x50 // dst port 80
        tcp[12] = 0x50 // data offset 5 words
        return ip + tcp + payload
    }

    @Test("carves the TCP application payload when detailed")
    func carvesPayload() {
        let payload = Array("PING".utf8)
        let dissected = PacketDissector().dissect(tcpPacket(payload: payload), linkType: .rawIP, detailed: true)
        #expect(dissected.applicationPayload == payload)
    }

    @Test("omits the payload on the fast path (not detailed)")
    func fastPathOmitsPayload() {
        let dissected = PacketDissector().dissect(tcpPacket(payload: [1, 2, 3]), linkType: .rawIP, detailed: false)
        #expect(dissected.applicationPayload == nil)
    }

    @Test("a pure ACK has no application payload")
    func pureAck() {
        let dissected = PacketDissector().dissect(tcpPacket(payload: []), linkType: .rawIP, detailed: true)
        #expect(dissected.applicationPayload == nil)
    }

    @Test("carves the payload without the field tree when carvePayload is set")
    func carveWithoutDetail() {
        let payload = Array("HELLO".utf8)
        let dissected = PacketDissector().dissect(
            tcpPacket(payload: payload), linkType: .rawIP, detailed: false, carvePayload: true
        )
        #expect(dissected.applicationPayload == payload)
        // Fast path: the field trees are still elided. (Bind outside #expect: the
        // macro's rethrows analysis rejects a keyPath passed straight to allSatisfy.)
        let fieldTreesElided = dissected.layers.allSatisfy(\.fields.isEmpty)
        #expect(fieldTreesElided)
    }
}
