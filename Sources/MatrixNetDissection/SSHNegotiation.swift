import Foundation
import MatrixNetModel

/// Passive SSH-2 transport negotiation, starting at the identification lines in both TCP streams.
enum SSHNegotiation {
    static func read(client: [UInt8], server: [UInt8]) -> CipherNegotiation? {
        guard var clientStream = try? stream(client, permitsPreamble: false),
              var serverStream = try? stream(server, permitsPreamble: true),
              let clientOffer = try? Proposal(stream: &clientStream),
              let serverOffer = try? Proposal(stream: &serverStream)
        else { return nil }

        func common(_ field: Field) -> [String] {
            let supported = Set(serverOffer[field])
            return clientOffer[field].filter { supported.contains($0) }
        }

        guard let (kex, host) = keyExchange(methods: common(.kex), hosts: common(.host)),
              let outbound = common(.clientCipher).first, let inbound = common(.serverCipher).first,
              validMAC(cipher: outbound, mac: common(.clientMAC).first),
              validMAC(cipher: inbound, mac: common(.serverMAC).first),
              !common(.clientCompression).isEmpty, !common(.serverCompression).isEmpty
        else { return nil }

        let guessesMatch = clientOffer[.kex].first == serverOffer[.kex].first
            && clientOffer[.host].first == serverOffer[.host].first
            && clientOffer[.kex].first == kex && clientOffer[.host].first == host
        guard (try? newKeys(stream: &clientStream, discardGuess: clientOffer.guess && !guessesMatch)) == true,
              (try? newKeys(stream: &serverStream, discardGuess: serverOffer.guess && !guessesMatch)) == true
        else { return nil }
        return CipherNegotiation(
            protocolName: "SSH",
            clientCipher: cipherNames[outbound] ?? "SSH (\(outbound))",
            serverCipher: cipherNames[inbound] ?? "SSH (\(inbound))",
            keyExchange: kex,
            evidence: "KEXINIT + NEWKEYS · C → S \(outbound) · S → C \(inbound) · \(host)"
        )
    }

    private enum Field: Int, CaseIterable {
        case kex, host, clientCipher, serverCipher, clientMAC, serverMAC
        case clientCompression, serverCompression, clientLanguage, serverLanguage
    }

    private struct Proposal {
        var lists: [[String]] = []
        let guess: Bool

        subscript(_ field: Field) -> [String] {
            lists[field.rawValue]
        }

        init(stream: inout ByteReader) throws {
            var payload = try SSHNegotiation.nextRelevantPacket(stream: &stream)
            guard try payload.readUInt8() == 20 else { throw DissectionError.malformed }
            try payload.skip(16) // cookie
            for field in Field.allCases {
                let bytes = try payload.readBytes(Int(payload.readUInt32()))
                if bytes.isEmpty, field == .clientLanguage || field == .serverLanguage {
                    lists.append([])
                } else {
                    guard bytes.allSatisfy({ (33 ... 126).contains($0) }),
                          let list = String(bytes: bytes, encoding: .ascii) else { throw DissectionError.malformed }
                    let parts = list.split(separator: ",", omittingEmptySubsequences: false)
                    guard parts.allSatisfy({ (1 ... 64).contains($0.utf8.count) })
                    else { throw DissectionError.malformed }
                    lists.append(parts.map(String.init))
                }
            }
            guess = try payload.readUInt8() != 0
            guard try payload.readUInt32() == 0, payload.remaining == 0 else { throw DissectionError.malformed }
        }
    }

    private static func keyExchange(methods: [String], hosts: [String]) -> (String, String)? {
        let signedHost = hosts.first { $0 != "null" }
        let eccHost = hosts.first { $0.hasPrefix("ecdsa-sha2-") }
        for method in methods {
            if method == "ext-info-s" || method == "ext-info-c" || method.hasPrefix("kex-strict-") {
                return nil // Negotiating an extension indicator requires disconnect (RFC 8308 §2.2).
            }
            let host: String? = if method.hasPrefix("gss-") {
                hosts.first // GSS authenticates the exchange itself (RFC 4462).
            } else if method == "ecmqv-sha2" {
                eccHost // Implicit authentication with the ECC host key (RFC 5656).
            } else {
                signedHost
            }
            if let host {
                return (method, host)
            }
        }
        return nil
    }

    private static func validMAC(cipher: String, mac: String?) -> Bool {
        switch cipher {
        case "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "chacha20-poly1305":
            true
        case "AEAD_AES_128_GCM", "AEAD_AES_256_GCM":
            mac == cipher
        default:
            mac != nil && mac != "AEAD_AES_128_GCM" && mac != "AEAD_AES_256_GCM"
        }
    }

    private static let cipherNames = [
        "aes128-gcm@openssh.com": "AES-128-GCM", "AEAD_AES_128_GCM": "AES-128-GCM",
        "aes256-gcm@openssh.com": "AES-256-GCM", "AEAD_AES_256_GCM": "AES-256-GCM",
        "chacha20-poly1305": "ChaCha20-Poly1305", "chacha20-poly1305@openssh.com": "ChaCha20-Poly1305",
        "arcfour": "RC4", "arcfour128": "RC4", "arcfour256": "RC4",
        "aes128-ctr": "AES-128-CTR", "aes192-ctr": "AES-192-CTR", "aes256-ctr": "AES-256-CTR",
        "aes128-cbc": "AES-128-CBC", "aes192-cbc": "AES-192-CBC", "aes256-cbc": "AES-256-CBC",
        "3des-cbc": "3DES-CBC", "des-cbc": "DES-CBC", "none": "none"
    ]

    private static func stream(_ bytes: [UInt8], permitsPreamble: Bool) throws -> ByteReader {
        var start = 0
        let limit = min(bytes.count, permitsPreamble ? 8192 : 255)
        while let end = bytes[start ..< limit].firstIndex(of: 10) {
            var line = bytes[start ..< end]
            if line.last == 13 {
                line = line.dropLast()
            }
            if line.starts(with: "SSH-".utf8) {
                guard end - start + 1 <= 255,
                      let prefix = ["SSH-2.0-", "SSH-1.99-"].first(where: { line.starts(with: $0.utf8) }),
                      let first = line.dropFirst(prefix.utf8.count).first, (33 ... 126).contains(first),
                      line.allSatisfy({ $0 >= 32 && $0 != 127 })
                else { throw DissectionError.malformed }
                return ByteReader(bytes, offset: end + 1)
            }
            guard permitsPreamble else { throw DissectionError.malformed }
            start = end + 1
        }
        throw DissectionError.malformed
    }

    private static func packet(stream: inout ByteReader) throws -> ByteReader {
        let length = try Int(stream.readUInt32())
        guard length <= stream.remaining, length <= 256 * 1024, (length + 4).isMultiple(of: 8)
        else { throw DissectionError.malformed }
        let padding = try Int(stream.readUInt8())
        guard padding >= 4, length > padding + 1 else { throw DissectionError.malformed }
        let payload = try stream.readBytes(length - 1 - padding)
        try stream.skip(padding)
        return ByteReader(payload)
    }

    private static func nextRelevantPacket(stream: inout ByteReader) throws -> ByteReader {
        while true {
            let payload = try packet(stream: &stream)
            // IGNORE, UNIMPLEMENTED, and DEBUG can be interleaved with a non-strict exchange.
            if try !(2 ... 4).contains(payload.peekUInt8(at: 0)) {
                return payload
            }
        }
    }

    private static func newKeys(stream: inout ByteReader, discardGuess: Bool) throws -> Bool {
        if discardGuess {
            _ = try packet(stream: &stream)
        }
        var sawKeyExchangeMessage = false
        while true {
            var payload = try nextRelevantPacket(stream: &stream)
            switch try payload.readUInt8() {
            case 21: return sawKeyExchangeMessage && payload.remaining == 0
            case 30 ... 49: sawKeyExchangeMessage = true
            default: return false
            }
        }
    }
}
