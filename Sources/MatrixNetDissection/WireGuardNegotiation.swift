import MatrixNetModel

/// WireGuard v1 uses a fixed AEAD. Bind an initiation to a response using
/// their clear indices and direction before reporting the protocol.
struct WireGuardNegotiation {
    private struct Pending {
        let source: Endpoint
        let initiation: Bool
        let index: UInt32
        let timestamp: Double
    }

    private var pending: [Pending] = []
    private var latestTimestamp = -Double.infinity

    mutating func observe(_ bytes: ArraySlice<UInt8>, source: Endpoint, timestamp: Double) -> CipherNegotiation? {
        let initiation = bytes.first == 1
        guard timestamp.isFinite, (initiation && bytes.count == 148) || (bytes.first == 2 && bytes.count == 92),
              bytes.dropFirst().prefix(3).allSatisfy({ $0 == 0 }) else { return nil }
        let index = bytes.dropFirst(initiation ? 4 : 8).prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        latestTimestamp = max(timestamp, latestTimestamp)
        // Keep 30 seconds of evidence per socket, including reordering and simultaneous handshakes.
        let cutoff = latestTimestamp - 30
        pending.removeAll { $0.timestamp < cutoff }
        guard timestamp >= cutoff else { return nil }
        guard pending.contains(where: { $0.source != source && $0.initiation != initiation && $0.index == index })
        else {
            if let duplicate = pending.firstIndex(where: { $0.source == source && $0.initiation == initiation
                    && $0.index == index
            }) {
                guard timestamp > pending[duplicate].timestamp else { return nil }
                pending.remove(at: duplicate)
            } else if pending.count == 16 {
                pending.removeFirst()
            }
            pending.append(Pending(source: source, initiation: initiation, index: index, timestamp: timestamp))
            return nil
        }
        return CipherNegotiation(
            protocolName: "WireGuard",
            clientCipher: "ChaCha20-Poly1305",
            serverCipher: "ChaCha20-Poly1305",
            keyExchange: "Curve25519 (WireGuard)",
            evidence: "WireGuard v1 · Initiation ↔ Response · receiver_index"
        )
    }
}
