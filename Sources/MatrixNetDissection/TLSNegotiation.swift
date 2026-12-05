import MatrixNetModel

/// Reads the visible server selection from contiguous, one-directional TLS records.
enum TLSNegotiation {
    // ServerHello is bounded by the 16-bit extensions vector, plus its fixed fields and session ID.
    private static let maxHelloSize = 65611
    private static let retryRandom: [UInt8] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
    ]

    static func read(_ stream: [UInt8]) -> CipherNegotiation? {
        var records = ByteReader(stream)
        var message = [UInt8]()
        var sawRetry = false
        do {
            while records.remaining >= 5 {
                let type = try records.readUInt8()
                let version = try records.readUInt16()
                let length = try Int(records.readUInt16())
                guard (0x0301 ... 0x0303).contains(version), (1 ... 16384).contains(length) else { return nil }
                if type == 0x14, sawRetry, message.isEmpty, length == 1, try records.readUInt8() == 1 {
                    continue // TLS 1.3 compatibility ChangeCipherSpec after HelloRetryRequest.
                }
                guard type == 0x16 else { return nil }
                try message.append(contentsOf: records.readBytes(length))
                guard message.first == 2 else { return nil }
                guard let size = handshakeSize(message) else { continue }
                guard size <= maxHelloSize else { return nil }
                guard message.count >= size else { continue }
                if let result = try selection(message, size: size) {
                    return result
                }
                guard !sawRetry, message.count == size else { return nil }
                sawRetry = true
                message.removeAll(keepingCapacity: true)
            }
        } catch { return nil }
        return nil
    }

    /// QUIC carries TLS handshake messages directly in its CRYPTO byte stream.
    static func readHandshake(_ message: [UInt8]) -> CipherNegotiation? {
        var bytes = message
        do {
            for _ in 0 ..< 2 { // An optional HelloRetryRequest precedes the final ServerHello.
                guard bytes.first == 2, let size = handshakeSize(bytes), size <= maxHelloSize,
                      bytes.count >= size else { return nil }
                if let result = try selection(bytes, size: size) {
                    return result
                }
                bytes = Array(bytes.dropFirst(size))
            }
        } catch { return nil }
        return nil
    }

    private static func handshakeSize(_ bytes: [UInt8]) -> Int? {
        guard bytes.count >= 4 else { return nil }
        return 4 + (Int(bytes[1]) << 16 | Int(bytes[2]) << 8 | Int(bytes[3]))
    }

    /// Returns nil for HelloRetryRequest and throws for malformed data.
    private static func selection(_ bytes: [UInt8], size: Int) throws -> CipherNegotiation? {
        var reader = ByteReader(Array(bytes.prefix(size)), offset: 4)
        let legacyVersion = try reader.readUInt16()
        guard (0x0301 ... 0x0303).contains(legacyVersion) else { throw DissectionError.malformed }
        let random = try reader.readBytes(32)
        let sessionSize = try Int(reader.readUInt8())
        guard sessionSize <= 32 else { throw DissectionError.malformed }
        try reader.skip(sessionSize)
        let suiteID = try reader.readUInt16()
        let compression = try reader.readUInt8()
        let retry = random == retryRandom
        let extensions = try readExtensions(&reader, retry: retry)
        let modern = extensions.modern
        guard !modern || (legacyVersion == 0x0303 && compression == 0),
              !retry || modern else { throw DissectionError.malformed }
        if retry {
            return nil
        }
        let suite = suites[suiteID]
        guard suiteID != 0, suiteID != 0x00FF, suiteID != 0x5600, !JA4.isGREASE(suiteID),
              suite == nil || modern == (suite?.exchange == nil) else { throw DissectionError.malformed }
        let version = modern ? "TLS 1.3" : "TLS 1.\(Int(legacyVersion) - 0x0301)"
        let hexID = HexFormat.hex16(suiteID)
        let cipher = suite?.cipher ?? "Unknown (\(hexID))"
        let exchange = modern ? extensions.exchange : suite?.exchange
        var evidence = "ServerHello: \(suite?.name ?? "Unknown suite") (\(hexID))"
        if let exchange {
            evidence += modern ? ", \(extensions.group == nil ? "pre_shared_key" : "key_share") \(exchange)"
                : ", suite key exchange \(exchange)"
        }
        if extensions.usesPSK, extensions.group != nil {
            evidence += ", pre_shared_key"
        }
        return CipherNegotiation(
            protocolName: version, clientCipher: cipher, serverCipher: cipher, keyExchange: exchange, evidence: evidence
        )
    }

    private struct Extensions {
        var modern = false
        var group: UInt16?
        var usesPSK = false

        var exchange: String? {
            guard let group else { return usesPSK ? "PSK" : nil }
            return groups[group]?.name ?? HexFormat.hex16(group)
        }
    }

    private static func readExtensions(_ reader: inout ByteReader, retry: Bool) throws -> Extensions {
        var result = Extensions()
        guard reader.remaining > 0 else { return result }
        let length = try Int(reader.readUInt16())
        guard length == reader.remaining else { throw DissectionError.malformed }
        var seen = Set<UInt16>()
        while reader.remaining > 0 {
            let kind = try reader.readUInt16()
            let size = try Int(reader.readUInt16())
            guard seen.insert(kind).inserted, size <= reader.remaining else { throw DissectionError.malformed }
            switch kind {
            case 0x002B:
                guard size == 2, try reader.readUInt16() == 0x0304 else { throw DissectionError.malformed }
                result.modern = true
            case 0x0029:
                guard size == 2 else { throw DissectionError.malformed }
                try reader.skip(2)
                result.usesPSK = true
            case 0x0033:
                result.group = try keyShare(&reader, size: size, retry: retry)
            default:
                try reader.skip(size)
            }
        }
        guard result.modern || (result.group == nil && !result.usesPSK) else { throw DissectionError.malformed }
        return result
    }

    private static func keyShare(_ reader: inout ByteReader, size: Int, retry: Bool) throws -> UInt16 {
        guard size >= 2 else { throw DissectionError.malformed }
        let group = try reader.readUInt16()
        if retry {
            guard size == 2 else { throw DissectionError.malformed }
        } else {
            let shareSize = try Int(reader.readUInt16())
            guard shareSize > 0, shareSize == size - 4 else { throw DissectionError.malformed }
            if let known = groups[group], known.serverShareSize != shareSize {
                throw DissectionError.malformed
            }
            try reader.skip(shareSize)
        }
        return group
    }

    /// Server key_exchange sizes from RFC 8446 §4.2.8, RFC 10024 §4.2 and draft-tls-westerbaan-xyber768d00.
    private static let groups: [UInt16: (name: String, serverShareSize: Int)] = [
        23: ("secp256r1", 65), 24: ("secp384r1", 97), 25: ("secp521r1", 133), 29: ("X25519", 32), 30: ("X448", 56),
        256: ("ffdhe2048", 256), 257: ("ffdhe3072", 384), 258: ("ffdhe4096", 512),
        259: ("ffdhe6144", 768), 260: ("ffdhe8192", 1024),
        4587: ("SecP256r1MLKEM768", 1153), 4588: ("X25519MLKEM768", 1120), 4589: ("SecP384r1MLKEM1024", 1665),
        25497: ("X25519Kyber768Draft00", 1120)
    ]

    private struct Suite {
        let name: String
        let cipher: String
        let exchange: String?

        init(_ name: String, _ cipher: String, _ exchange: String?) {
            self.name = name
            self.cipher = cipher
            self.exchange = exchange
        }
    }

    /// Common TLS cipher suites, keyed by IANA's TLS Cipher Suites registry wire values.
    /// Unknown wire values are preserved so new suites never inherit an unrelated algorithm.
    private static let suites: [UInt16: Suite] = [
        0x0001: Suite("TLS_RSA_WITH_NULL_MD5", "NULL", "RSA"),
        0x0002: Suite("TLS_RSA_WITH_NULL_SHA", "NULL", "RSA"),
        0x0003: Suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "RC4", "RSA"),
        0x0004: Suite("TLS_RSA_WITH_RC4_128_MD5", "RC4", "RSA"),
        0x0005: Suite("TLS_RSA_WITH_RC4_128_SHA", "RC4", "RSA"),
        0x0009: Suite("TLS_RSA_WITH_DES_CBC_SHA", "DES-CBC", "RSA"),
        0x000A: Suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES-CBC", "RSA"),
        0x0016: Suite("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES-CBC", "DHE"),
        0x0018: Suite("TLS_DH_anon_WITH_RC4_128_MD5", "RC4", "DH"),
        0x002F: Suite("TLS_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", "RSA"),
        0x0032: Suite("TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "AES-128-CBC", "DHE"),
        0x0033: Suite("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", "DHE"),
        0x0035: Suite("TLS_RSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", "RSA"),
        0x0038: Suite("TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "AES-256-CBC", "DHE"),
        0x0039: Suite("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", "DHE"),
        0x003C: Suite("TLS_RSA_WITH_AES_128_CBC_SHA256", "AES-128-CBC", "RSA"),
        0x003D: Suite("TLS_RSA_WITH_AES_256_CBC_SHA256", "AES-256-CBC", "RSA"),
        0x0067: Suite("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "AES-128-CBC", "DHE"),
        0x006B: Suite("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "AES-256-CBC", "DHE"),
        0x008C: Suite("TLS_PSK_WITH_AES_128_CBC_SHA", "AES-128-CBC", "PSK"),
        0x008D: Suite("TLS_PSK_WITH_AES_256_CBC_SHA", "AES-256-CBC", "PSK"),
        0x009C: Suite("TLS_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "RSA"),
        0x009D: Suite("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "RSA"),
        0x009E: Suite("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "DHE"),
        0x009F: Suite("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "DHE"),
        0x00A8: Suite("TLS_PSK_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "PSK"),
        0x00A9: Suite("TLS_PSK_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "PSK"),
        0x00C6: Suite("TLS_SM4_GCM_SM3", "SM4-GCM", nil),
        0x00C7: Suite("TLS_SM4_CCM_SM3", "SM4-CCM", nil),
        0x1301: Suite("TLS_AES_128_GCM_SHA256", "AES-128-GCM", nil),
        0x1302: Suite("TLS_AES_256_GCM_SHA384", "AES-256-GCM", nil),
        0x1303: Suite("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", nil),
        0x1304: Suite("TLS_AES_128_CCM_SHA256", "AES-128-CCM", nil),
        0x1305: Suite("TLS_AES_128_CCM_8_SHA256", "AES-128-CCM-8", nil),
        0x1306: Suite("TLS_AEGIS_256_SHA512", "AEGIS-256", nil),
        0x1307: Suite("TLS_AEGIS_128L_SHA256", "AEGIS-128L", nil),
        0xC007: Suite("TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "RC4", "ECDHE"),
        0xC008: Suite("TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "3DES-CBC", "ECDHE"),
        0xC009: Suite("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", "ECDHE"),
        0xC00A: Suite("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", "ECDHE"),
        0xC011: Suite("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "RC4", "ECDHE"),
        0xC012: Suite("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "3DES-CBC", "ECDHE"),
        0xC013: Suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "AES-128-CBC", "ECDHE"),
        0xC014: Suite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "AES-256-CBC", "ECDHE"),
        0xC023: Suite("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "AES-128-CBC", "ECDHE"),
        0xC024: Suite("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "AES-256-CBC", "ECDHE"),
        0xC027: Suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "AES-128-CBC", "ECDHE"),
        0xC028: Suite("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "AES-256-CBC", "ECDHE"),
        0xC02B: Suite("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "ECDHE"),
        0xC02C: Suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "ECDHE"),
        0xC02F: Suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "ECDHE"),
        0xC030: Suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "ECDHE"),
        0xC09C: Suite("TLS_RSA_WITH_AES_128_CCM", "AES-128-CCM", "RSA"),
        0xC09D: Suite("TLS_RSA_WITH_AES_256_CCM", "AES-256-CCM", "RSA"),
        0xC09E: Suite("TLS_DHE_RSA_WITH_AES_128_CCM", "AES-128-CCM", "DHE"),
        0xC09F: Suite("TLS_DHE_RSA_WITH_AES_256_CCM", "AES-256-CCM", "DHE"),
        0xC0A0: Suite("TLS_RSA_WITH_AES_128_CCM_8", "AES-128-CCM-8", "RSA"),
        0xC0A1: Suite("TLS_RSA_WITH_AES_256_CCM_8", "AES-256-CCM-8", "RSA"),
        0xC0AC: Suite("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "AES-128-CCM", "ECDHE"),
        0xC0AD: Suite("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "AES-256-CCM", "ECDHE"),
        0xC0AE: Suite("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "AES-128-CCM-8", "ECDHE"),
        0xC0AF: Suite("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "AES-256-CCM-8", "ECDHE"),
        0xCCA8: Suite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "ECDHE"),
        0xCCA9: Suite("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "ECDHE"),
        0xCCAA: Suite("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "DHE"),
        0xCCAB: Suite("TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "PSK"),
        0xCCAC: Suite("TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "ECDHE-PSK"),
        0xCCAD: Suite("TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "DHE-PSK"),
        0xCCAE: Suite("TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "RSA-PSK"),
        0xD001: Suite("TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", "AES-128-GCM", "ECDHE-PSK"),
        0xD002: Suite("TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384", "AES-256-GCM", "ECDHE-PSK")
    ]
}
