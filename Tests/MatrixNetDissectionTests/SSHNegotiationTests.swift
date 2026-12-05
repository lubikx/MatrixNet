import Foundation
import MatrixNetModel
import Testing
@testable import MatrixNetDissection

@Suite("SSH initial negotiation")
struct SSHNegotiationTests {
    private struct Offer {
        var kex = "curve25519-sha256"
        var host = "ssh-ed25519"
        var outbound = "aes256-gcm@openssh.com,arcfour"
        var inbound = "arcfour128,aes256-gcm@openssh.com"
        var outboundMAC = "hmac-sha2-256"
        var inboundMAC = "hmac-sha2-256"
        var compression = "none"
        var guess = false

        var payload: [UInt8] {
            var bytes = [20] as [UInt8]
            bytes += Array(repeating: 0x11, count: 16)
            for list in [kex, host, outbound, inbound, outboundMAC, inboundMAC, compression, compression, "", ""] {
                bytes += SSHNegotiationTests.word(list.utf8.count) + Array(list.utf8)
            }
            return bytes + [guess ? 1 : 0, 0, 0, 0, 0]
        }
    }

    private static func word(_ value: Int) -> [UInt8] {
        [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) }
    }

    private func packet(_ payload: [UInt8]) -> [UInt8] {
        var padding = 4
        while !(5 + payload.count + padding).isMultiple(of: 8) {
            padding += 1
        }
        return Self.word(1 + payload.count + padding) + [UInt8(padding)] + payload + Array(repeating: 0, count: padding)
    }

    private func stream(
        _ offer: Offer,
        banner: String = "SSH-2.0-test\r\n",
        following: [[UInt8]] = [[30, 0], [21]]
    ) -> [UInt8] {
        Array(banner.utf8) + packet(offer.payload) + following.flatMap(packet)
    }

    @Test func clientPreferenceSelectsEachDirectionAndKeyExchange() throws {
        let client = Offer(kex: "mlkem768x25519-sha256,curve25519-sha256", host: "rsa-sha2-256,ssh-ed25519")
        let server = Offer(
            kex: "curve25519-sha256,mlkem768x25519-sha256",
            outbound: "arcfour,aes256-gcm@openssh.com",
            inbound: "aes256-gcm@openssh.com,arcfour128",
            outboundMAC: "hmac-sha2-512"
        )
        let result = try #require(SSHNegotiation.read(
            client: stream(client),
            server: stream(server, banner: "Welcome\r\nSSH-1.99-test\n")
        ))
        #expect(result.protocolName == "SSH")
        #expect(result.keyExchange == "mlkem768x25519-sha256")
        #expect(result.clientCipher == "AES-256-GCM")
        #expect(result.serverCipher == "RC4")
        for value in ["aes256-gcm@openssh.com", "arcfour128", "ssh-ed25519", "KEXINIT", "NEWKEYS"] {
            #expect(result.evidence.contains(value))
        }
    }

    @Test func openSSHChaChaUsesImplicitMACInBothDirections() {
        let cipher = "chacha20-poly1305@openssh.com"
        let client = Offer(outbound: cipher, inbound: cipher)
        let server = Offer(outbound: cipher, inbound: cipher, outboundMAC: "hmac-sha1", inboundMAC: "hmac-sha1")
        let result = SSHNegotiation.read(client: stream(client), server: stream(server))
        #expect(result?.serverCipher == "ChaCha20-Poly1305")
    }

    @Test func reassemblesOpenSSHHybridExchangeInEitherLocalRole() throws {
        let client = try #require(Data(
            base64Encoded: OpenSSHNegotiationFixture.client,
            options: .ignoreUnknownCharacters
        ))
        let server = try #require(Data(
            base64Encoded: OpenSSHNegotiationFixture.server,
            options: .ignoreUnknownCharacters
        ))
        for localIsClient in [true, false] {
            var handshake = TCPEncryptionHandshake()
            let syn = TCPSegment(flags: .syn, sequence: 700, acknowledgement: 0, payloadLength: 0)
            let ack = TCPSegment(flags: [.syn, .ack], sequence: 900, acknowledgement: 701, payloadLength: 0)
            _ = handshake.observe(syn, payload: [], outbound: localIsClient)
            _ = handshake.observe(ack, payload: [], outbound: !localIsClient)
            var result: CipherNegotiation?
            for (stream, initial, outbound) in [(client, UInt32(701), localIsClient), (server, 901, !localIsClient)] {
                for start in stride(from: 0, to: stream.count, by: 137) {
                    let chunk = Array(stream[start ..< min(start + 137, stream.count)])
                    let segment = TCPSegment(
                        flags: .ack,
                        sequence: initial + UInt32(start),
                        acknowledgement: 0,
                        payloadLength: chunk.count
                    )
                    result = handshake.observe(segment, payload: chunk[...], outbound: outbound)
                    if start + chunk.count != stream.count {
                        #expect(result == nil)
                    }
                }
            }
            // Independent expected values from the fixture client's ssh -vv log.
            #expect(result?.keyExchange == "mlkem768x25519-sha256")
            #expect(result?.clientCipher == "AES-256-GCM")
            #expect(result?.serverCipher == "AES-256-GCM")
        }
    }

    @Test func normalizesLegacyDESForTheWeakCipherRating() {
        let offer = Offer(inbound: "des-cbc")
        #expect(SSHNegotiation.read(client: stream(offer), server: stream(offer))?.serverCipher == "DES-CBC")
    }

    @Test func unknownWireNameCannotMasqueradeAsARatedCipher() throws {
        let offer = Offer(outbound: "AES-256-GCM", inbound: "none")
        let value = try #require(SSHNegotiation.read(client: stream(offer), server: stream(offer)))
        #expect(value.clientCipher == "SSH (AES-256-GCM)")
        #expect(DataCipherRating.classify(value.clientCipher) == .unknown)
        #expect(value.serverCipher == "none")
        #expect(value.evidence.contains("C → S AES-256-GCM"))
    }

    @Test func rejectsIncompatibleOrMalformedOffers() {
        for server in [
            Offer(kex: "diffie-hellman-group14-sha256"), Offer(host: "rsa-sha2-256"),
            Offer(inbound: "aes128-cbc"), Offer(inboundMAC: "hmac-sha1"), Offer(compression: "zlib"),
            Offer(outbound: "aes256-gcm@openssh.com,"), Offer(host: "ssh-ed25519,invalid name")
        ] {
            #expect(SSHNegotiation.read(client: stream(Offer()), server: stream(server)) == nil)
        }
    }

    @Test func requiresMatchingRFC5647CipherAndMAC() {
        let cipher = "AEAD_AES_256_GCM"
        let paired = Offer(outbound: cipher, outboundMAC: cipher)
        #expect(SSHNegotiation.read(client: stream(paired), server: stream(paired))?.clientCipher == "AES-256-GCM")
        for invalid in [Offer(outbound: cipher), Offer(outbound: "aes128-cbc", outboundMAC: cipher)] {
            #expect(SSHNegotiation.read(client: stream(invalid), server: stream(invalid)) == nil)
        }
    }

    @Test func selectsTheFirstKexWithASuitableHostKey() {
        let offer = Offer(kex: "ecmqv-sha2,curve25519-sha256")
        #expect(SSHNegotiation.read(client: stream(offer), server: stream(offer))?.keyExchange == "curve25519-sha256")
    }

    @Test func rejectsExtensionIndicatorsAsKexAndNullHostKeyForSignedKex() {
        for offer in [
            Offer(kex: "ext-info-c,curve25519-sha256"),
            Offer(kex: "kex-strict-s-v00@openssh.com"),
            Offer(host: "null")
        ] {
            #expect(SSHNegotiation.read(client: stream(offer), server: stream(offer)) == nil)
        }
    }

    @Test func requiresBothCompleteNewKeysPacketsAndStopsAtEncryption() {
        let bytes = stream(Offer())
        for end in bytes.indices {
            #expect(SSHNegotiation.read(client: Array(bytes[..<end]), server: bytes) == nil)
            #expect(SSHNegotiation.read(client: bytes, server: Array(bytes[..<end])) == nil)
        }
        #expect(SSHNegotiation.read(client: bytes + [0xFF], server: bytes + [0xFF]) != nil)
        #expect(SSHNegotiation.read(client: bytes, server: stream(Offer(), following: [[31], [21, 0]])) == nil)
        #expect(SSHNegotiation.read(client: bytes, server: stream(Offer(), following: [[1], [21]])) == nil)
        #expect(SSHNegotiation.read(client: bytes, server: stream(Offer(), following: [[21]])) == nil)
    }

    @Test func discardsWrongOptimisticGuessWithoutCountingItAsNewKeys() {
        let client = Offer(host: "rsa-sha2-256,ssh-ed25519", guess: true)
        let server = stream(Offer())
        #expect(SSHNegotiation.read(client: stream(client, following: [[21]]), server: server) == nil)
        #expect(SSHNegotiation.read(client: stream(client, following: [[34], [30], [21]]), server: server) != nil)
        #expect(SSHNegotiation.read(client: stream(Offer(guess: true)), server: server) != nil)
    }

    @Test func checksBannerAndBinaryFraming() {
        let valid = stream(Offer())
        for banner in ["SSH-1.5-test\r\n", "SSH-2.0-\r\n", "junk\r\nSSH-2.0-test\r\n"] {
            #expect(SSHNegotiation.read(client: stream(Offer(), banner: banner), server: valid) == nil)
        }
        let banner = Array("SSH-2.0-test\r\n".utf8)
        for payload in [Array(Offer().payload.dropLast()), Offer().payload + [0], [21]] {
            #expect(SSHNegotiation.read(client: banner + packet(payload) + packet([21]), server: valid) == nil)
        }
        var invalidPadding = valid
        invalidPadding[banner.count + 4] = 3
        #expect(SSHNegotiation.read(client: invalidPadding, server: valid) == nil)
    }
}
