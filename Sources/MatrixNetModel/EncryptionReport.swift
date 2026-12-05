/// The rating applies only to the selected data cipher. Key agreement is assessed separately.
public enum DataCipherRating: Hashable, Sendable {
    case modernAEAD, nonAEAD, avoid, unknown, mixed

    public static func classify(_ cipher: String?) -> Self {
        switch cipher {
        case "AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-128-CCM", "AES-256-CCM": .modernAEAD
        case "AES-128-CTR", "AES-192-CTR", "AES-256-CTR", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC": .nonAEAD
        case "RC4", "3DES-CBC", "DES-CBC", "none", "NULL": .avoid
        default: .unknown
        }
    }
}

public enum KeyExchangeRating: Sendable {
    case classical, hybrid, preShared, wireGuard, suiteOnly, unknown

    public static func classify(_ algorithm: String?, protocolName: String) -> Self {
        guard let algorithm else { return .unknown }
        if protocolName == "WireGuard" {
            return algorithm == "Curve25519 (WireGuard)" ? .wireGuard : .unknown
        }
        if protocolName == "SSH" {
            return ssh(algorithm)
        }
        if ["TLS 1.0", "TLS 1.1", "TLS 1.2"].contains(protocolName) {
            return .suiteOnly
        }
        guard protocolName == "TLS 1.3" || protocolName.hasPrefix("QUIC ") else { return .unknown }
        let group = algorithm.hasPrefix("PSK + ") ? String(algorithm.dropFirst("PSK + ".count)) : algorithm
        switch group {
        case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024": return .hybrid
        case "X25519", "X448", "secp256r1", "secp384r1", "secp521r1", "ECDHE", "DH", "DHE", "RSA",
             "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
             "ECDHE-PSK", "DHE-PSK", "RSA-PSK": return .classical
        case "PSK": return .preShared
        default: return .unknown
        }
    }

    private static func ssh(_ algorithm: String) -> Self {
        switch algorithm {
        case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
             "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com": .hybrid
        case "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
             "curve25519-sha256", "curve25519-sha256@libssh.org",
             "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
             "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
             "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256": .classical
        default: .unknown
        }
    }
}

public enum EncryptionGrouping: CaseIterable, Sendable {
    case cipher, application, endpoint
}

public enum EncryptionGroupID: Hashable, Sendable {
    case cipher(String?), application(String), endpoint(Endpoint)

    public var name: String? {
        switch self {
        case let .cipher(value): value
        case let .application(value): value
        case let .endpoint(value): value.encryptionAddress
        }
    }
}

public extension Endpoint {
    var encryptionAddress: String {
        if port == 0 {
            return address.description
        }
        return address.isIPv6 ? "[\(address)]:\(port)" : "\(address):\(port)"
    }
}

public struct EncryptionGroup: Identifiable, Sendable {
    public let id: EncryptionGroupID
    public let rating: DataCipherRating
    public let observations: [EncryptionObservation]
}

public enum EncryptionReport {
    public static func groups(
        _ observations: [EncryptionObservation],
        by mode: EncryptionGrouping
    ) -> [EncryptionGroup] {
        var buckets: [EncryptionGroupID: [EncryptionObservation]] = [:]
        for observation in observations {
            switch mode {
            case .cipher:
                for cipher in ciphers(observation) {
                    buckets[.cipher(cipher), default: []].append(observation)
                }
            case .application: buckets[.application(observation.appName), default: []].append(observation)
            case .endpoint: buckets[.endpoint(observation.endpoint), default: []].append(observation)
            }
        }
        return buckets.map { id, flows in
            let rating: DataCipherRating
            if case let .cipher(cipher) = id {
                rating = .classify(cipher)
            } else {
                let ratings = Set(flows.flatMap(ciphers).map(DataCipherRating.classify))
                rating = ratings.count > 1 ? .mixed : ratings.first ?? .unknown
            }
            return EncryptionGroup(id: id, rating: rating, observations: flows)
        }.sorted { lhs, rhs in
            if lhs.observations.count != rhs.observations
                .count {
                return lhs.observations.count > rhs.observations.count
            }
            guard let left = lhs.id.name else { return false }
            guard let right = rhs.id.name else { return true }
            return left < right
        }
    }

    /// The same flow can contribute to two cipher groups when SSH directions differ.
    public static func ciphers(_ observation: EncryptionObservation) -> [String?] {
        guard let value = observation.negotiation else { return [nil] }
        return value.clientCipher == value.serverCipher ? [value.clientCipher] : [
            value.clientCipher,
            value.serverCipher
        ]
    }
}
