import MatrixNetModel
import Testing
@testable import MatrixNetDissection

@Suite("QUIC v1 negotiation")
struct QUICNegotiationTests {
    private let client = Endpoint(address: .v4(1), port: 50123)
    private let server = Endpoint(address: .v4(2), port: 443)
    private let clientInitial = hexBytes(QUICTestVectors.appendixAProtectedClientInitial)
    /// RFC 9001 Appendix A.3. The first frame acknowledges the client's Initial.
    private let serverInitial = hex("""
    cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
    5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
    dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
    022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
    2158407dd074ee
    """)

    @Test func appendixAExchange() throws {
        var connection = QUICNegotiation()
        #expect(connection.observe(clientInitial, source: client) == nil)
        let selection = connection.observe(serverInitial, source: server)
        let result = try #require(selection)
        #expect(result.protocolName == "QUIC v1 / TLS 1.3")
        #expect(result.clientCipher == "AES-128-GCM")
        #expect(result.serverCipher == "AES-128-GCM")
        #expect(result.keyExchange == "X25519")
        #expect(result.evidence.contains("TLS_AES_128_GCM_SHA256"))
    }

    @Test func reportsNegotiatedChaChaWhileInitialPacketsUseAES() throws {
        // RFC 9001 A.2/A.3 with the client's second offer and server selection
        // changed to 0x1303. Both authentication tags use the public RFC AES-GCM keys.
        var offer = clientInitial
        offer[70] = 0x16
        offer.replaceSubrange((offer.count - 16)..., with: hex("d076a492631b8be184b4e615617906c0"))
        var reply = serverInitial
        reply[69] = 0x44
        reply.replaceSubrange((reply.count - 16)..., with: hex("e6e29ef56c9a8158f472171b1e1dcc78"))

        var connection = QUICNegotiation()
        _ = connection.observe(offer, source: client)
        let selection = connection.observe(reply, source: server)
        let result = try #require(selection)
        #expect(result.clientCipher == "ChaCha20-Poly1305")
        #expect(result.serverCipher == "ChaCha20-Poly1305")
        #expect(result.evidence.contains("TLS_CHACHA20_POLY1305_SHA256"))
        #expect(result.evidence.contains("0x1303"))
    }

    @Test func requiresMatchingClientAndIntactServerEvidence() {
        var connection = QUICNegotiation()
        #expect(connection.observe(serverInitial, source: server) == nil)
        var corruptedClient = clientInitial
        corruptedClient[corruptedClient.count - 1] ^= 1
        #expect(connection.observe(corruptedClient, source: client) == nil)
        #expect(connection.observe(serverInitial, source: server) == nil)
        _ = connection.observe(clientInitial, source: client)
        #expect(connection.observe(serverInitial, source: client) == nil)
        var corrupted = serverInitial
        corrupted[corrupted.count - 1] ^= 1
        #expect(connection.observe(corrupted, source: server) == nil)
        #expect(connection.observe(Array(serverInitial.dropLast()), source: server) == nil)
        #expect(connection.observe(serverInitial, source: server)?.clientCipher == "AES-128-GCM")
    }

    @Test func identifiesFreshClientInitialOnReusedSocket() {
        // RFC 9001 ClientHello prefix in an Initial with a second DCID, with and without a Retry token.
        let fresh = hex("""
        c20000000108a15f719c65a5b217000028a8ab675542e31647b77c0dc9c90cba
        4b34ea539d14d807f3b9254dd2969c074e7aa4e78f57011d3d
        """)
        let token = hex("""
        c20000000108a15f719c65a5b217000361626328a8ab675542e31647b77c0dc9c90cba
        4b34ea539d14d807f3662ecbe80958f0b0585153bdc72d9dc8
        """)
        var state = QUICNegotiation()
        #expect(!state.isNewClientInitial(clientInitial[...], source: client))
        _ = state.observe(clientInitial, source: client)
        #expect(state.isNewClientInitial(fresh[...], source: client))
        #expect(!state.isNewClientInitial(clientInitial[...], source: client))
        #expect(!state.isNewClientInitial(fresh[...], source: server))
        #expect(!state.isNewClientInitial(token[...], source: client))
        #expect(!state.isNewClientInitial(fresh.dropLast(), source: client))
    }

    @Test func reorderedCryptoRetransmissionAndGaps() {
        var stream = QUICHandshakePrefix()
        // PING, ACK_ECN with an additional ACK range and ECN counts, then CRYPTO.
        stream.addFrames(hex("0103 0a000100 0000 010203 060302 cdef"))
        #expect(stream.contiguous.isEmpty)
        stream.addFrames(hex("060302 cdef"))
        stream.addFrames(hex("060002 0200"))
        #expect(stream.contiguous == [2, 0])
        stream.addFrames(hex("060102 00ab"))
        #expect(stream.contiguous == hex("0200abcdef"))
    }

    @Test func rejectsConflictingFragmentsAndBoundsOffsets() {
        var stream = QUICHandshakePrefix()
        stream.addFrames(hex("06 ffffffffffffffff 01 ff"))
        #expect(stream.contiguous.isEmpty)
        stream.addFrames(hex("060002 aabb"))
        stream.addFrames(hex("060101 cc"))
        #expect(stream.contiguous.isEmpty)
        stream.addFrames(hex("060002 aabb"))
        #expect(stream.contiguous.isEmpty)
    }
}
