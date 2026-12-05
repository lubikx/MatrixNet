import Testing
@testable import MatrixNetDissection

@Suite("TLS ServerHello negotiation")
struct TLSNegotiationTests {
    /// RFC 8448 section 3, Simple 1-RTT Handshake, complete server handshake record.
    private let rfc8448 = hex("""
    16 0303 005a 02 000056 0303
    a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928
    00 1301 00 002e 0033 0024 001d 0020
    c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f
    002b 0002 0304
    """)

    /// TLS 1.2 ServerHello with a nonempty session ID and renegotiation_info extension.
    private let tls12 = hex("""
    16 0303 0033 02 00002f 0303
    4ca2a3134c29fbab1f3a5bd3ff3a8dfb02a1719734a61b2c4a873cf48d9cb192
    02 0afe c030 00 0005 ff01 0001 00
    """)

    @Test func rfc8448Negotiation() throws {
        let result = try #require(TLSNegotiation.read(rfc8448))
        #expect(result.protocolName == "TLS 1.3")
        #expect(result.clientCipher == "AES-128-GCM")
        #expect(result.serverCipher == result.clientCipher)
        #expect(result.keyExchange == "X25519")
        #expect(result.evidence.contains("TLS_AES_128_GCM_SHA256"))
        #expect(result.evidence.contains("0x1301"))
    }

    @Test func legacyNegotiation() throws {
        let result = try #require(TLSNegotiation.read(tls12))
        #expect(result.protocolName == "TLS 1.2")
        #expect(result.clientCipher == "AES-256-GCM")
        #expect(result.keyExchange == "ECDHE")
        #expect(result.evidence.contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"))
        #expect(result.evidence.lowercased().contains("0xc030"))
        var rc4 = tls12
        rc4.replaceSubrange(46 ..< 48, with: [0, 5])
        #expect(TLSNegotiation.read(rc4)?.clientCipher == "RC4")
        #expect(TLSNegotiation.read(rc4)?.keyExchange == "RSA")
    }

    @Test func unknownSuiteRetainsID() throws {
        var unknown = tls12
        unknown.replaceSubrange(46 ..< 48, with: [0xFE, 0x99])
        let result = try #require(TLSNegotiation.read(unknown))
        #expect(result.clientCipher.lowercased().contains("0xfe99"))
        #expect(result.keyExchange == nil)
        #expect(result.evidence.lowercased().contains("0xfe99"))
    }

    @Test func selectedPSKAndMissingKeyShare() throws {
        // TLS 1.3 selected PSK identity index 0 with no key_share.
        let prefix = Array(rfc8448[9 ..< 44])
        let selected = prefix + hex("1303 00 000c 002b 0002 0304 0029 0002 0000")
        let psk = try #require(TLSNegotiation.read(record(handshake(selected))))
        #expect(psk.keyExchange == "PSK")
        #expect(psk.clientCipher == "ChaCha20-Poly1305")
        let missing = prefix + hex("1302 00 0006 002b 0002 0304")
        let result = try #require(TLSNegotiation.read(record(handshake(missing))))
        #expect(result.clientCipher == "AES-256-GCM")
        #expect(result.keyExchange == nil)
    }

    @Test func skipsRetryUntilFinalServerHello() {
        let retry = record(handshake(hex("""
        0303 cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c
        00 1301 00 000c 002b 0002 0304 0033 0002 001d
        """)))
        #expect(TLSNegotiation.read(retry) == nil)
        #expect(TLSNegotiation.read(retry + hex("14 0303 0001 01") + rfc8448)?.keyExchange == "X25519")
        #expect(TLSNegotiation.readHandshake(Array(retry.dropFirst(5) + rfc8448.dropFirst(5)))?.keyExchange == "X25519")
    }

    @Test func hybridGroupWithResumptionPSK() throws {
        // X25519MLKEM768 server share is 1088 bytes of ML-KEM ciphertext plus a 32-byte X25519 share.
        let extensions = hex("002b 0002 0304 0029 0002 0000 0033 0464 11ec 0460")
        let body = Array(rfc8448[9 ..< 44]) + hex("1302 00 0474") + extensions + [UInt8](repeating: 1, count: 1120)
        let result = try #require(TLSNegotiation.readHandshake(hex("02 00049c") + body))
        #expect(result.keyExchange == "X25519MLKEM768")
        #expect(result.evidence.contains("pre_shared_key"))
    }

    @Test func knownGroupsRejectWrongServerShareLength() {
        // The RFC 8448 fixture has a 32-byte X25519 share. Changing the group
        // keeps all enclosing lengths valid but cannot establish one of these exchanges.
        for group: UInt16 in [23, 24, 25, 30, 256, 257, 258, 259, 260, 4587, 4588, 4589, 25497] {
            var bytes = rfc8448
            bytes.replaceSubrange(53 ..< 55, with: [UInt8(group >> 8), UInt8(truncatingIfNeeded: group)])
            #expect(TLSNegotiation.read(bytes) == nil)
        }
    }

    @Test func handlesRecordFragmentationAtEveryBoundary() {
        let message = Array(rfc8448.dropFirst(5))
        for split in 1 ..< message.count {
            let stream = record(Array(message.prefix(split))) + record(Array(message.dropFirst(split)))
            #expect(TLSNegotiation.read(stream)?.clientCipher == "AES-128-GCM")
        }
    }

    @Test func rejectsTruncatedAndMalformedEvidence() {
        for length in 0 ..< rfc8448.count {
            #expect(TLSNegotiation.read(Array(rfc8448.prefix(length))) == nil)
        }
        // Record content type, record version, handshake type, handshake size,
        // legacy version, session ID length, compression, extensions and key_share lengths.
        let corruptions: [(Int, UInt8)] = [
            (0, 0x17), (1, 0x01), (5, 0x01), (8, 0xFF), (10, 0x04),
            (43, 33), (46, 1), (48, 0x2D), (52, 0x25), (56, 0x1F)
        ]
        for (index, replacement) in corruptions {
            var bytes = rfc8448
            bytes[index] = replacement
            #expect(TLSNegotiation.read(bytes) == nil)
        }
        // CCS followed by encrypted TLS 1.2 handshake bytes cannot establish a suite.
        #expect(TLSNegotiation.read(hex("14 0303 0001 01") + tls12) == nil)
    }

    private func record(_ payload: [UInt8]) -> [UInt8] {
        [0x16, 3, 3, 0, UInt8(payload.count)] + payload
    }

    private func handshake(_ body: [UInt8]) -> [UInt8] {
        [2, 0, 0, UInt8(body.count)] + body
    }
}
