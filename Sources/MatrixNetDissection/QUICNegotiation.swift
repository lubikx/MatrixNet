import MatrixNetModel

/// One QUIC v1 exchange within a single interface and UDP endpoint pair.
struct QUICNegotiation {
    private struct ClientInitial {
        let endpoint: Endpoint
        let dcid: [UInt8]
        let scid: [UInt8]
        let serverKeys: QUICKeys
    }

    private var client: ClientInitial?
    private var beforeRetryDCID: [UInt8]?
    private var serverCID: [UInt8]?
    private var handshake = QUICHandshakePrefix()

    /// Two connections can share a UDP socket and even a zero-length client SCID.
    /// For an older connection require the matching Initial keys on the server side.
    func owns(_ header: QUICInitial, packet: [UInt8], source: Endpoint) -> Bool {
        guard let client else { return false }
        if client.endpoint == source {
            return header.scid == client.scid && (header.dcid == client.dcid || header.dcid == beforeRetryDCID)
        }
        guard header.dcid == client.scid, serverCID == nil || header.scid == serverCID else { return false }
        return QUICInitialCrypto.decryptInitial(packet, header: header, keys: client.serverKeys) != nil
    }

    func isNewClientInitial(_ payload: ArraySlice<UInt8>, source: Endpoint) -> Bool {
        guard let client, client.endpoint == source, let first = payload.first,
              first & 0xF0 == 0xC0 else { return false }
        let packet = Array(payload)
        guard let header = QUICInitial.parse(packet), header.version == 1,
              header.dcid.count >= 8, header.dcid.count <= 20, header.scid.count <= 20,
              header.scid != client.scid || (header.dcid != client.dcid && header.dcid != beforeRetryDCID),
              header.scid != client.scid || header.tokenLength == 0 else { return false }
        return Self.startsClientHello(packet, header: header)
    }

    mutating func observe(_ payload: [UInt8], source: Endpoint) -> CipherNegotiation? {
        guard let header = QUICInitial.parse(payload), header.version == 1,
              header.scid.count <= 20, header.dcid.count <= 20 else { return nil }
        if let client, client.endpoint != source {
            guard header.dcid == client.scid, header.tokenLength == 0,
                  serverCID == nil || serverCID == header.scid,
                  let frames = QUICInitialCrypto.decryptInitial(payload, header: header, keys: client.serverKeys)
            else { return nil }
            serverCID = header.scid
            handshake.addFrames(frames)
            guard let tls = TLSNegotiation.readHandshake(handshake.contiguous), tls.protocolName == "TLS 1.3"
            else { return nil }
            return CipherNegotiation(
                protocolName: "QUIC v1 / TLS 1.3",
                clientCipher: tls.clientCipher,
                serverCipher: tls.serverCipher,
                keyExchange: tls.keyExchange,
                evidence: "QUIC v1 Initial CRYPTO, " + tls.evidence
            )
        }
        guard client?.scid != header.scid || (client?.dcid != header.dcid && beforeRetryDCID != header.dcid),
              Self.startsClientHello(payload, header: header) else { return nil }
        beforeRetryDCID = header.tokenLength > 0 && client?.scid == header.scid ? client?.dcid : nil
        client = ClientInitial(
            endpoint: source,
            dcid: header.dcid,
            scid: header.scid,
            serverKeys: QUICInitialCrypto.initialSecrets(dcid: header.dcid, server: true)
        )
        serverCID = nil
        handshake = QUICHandshakePrefix()
        return nil
    }

    private static func startsClientHello(_ packet: [UInt8], header: QUICInitial) -> Bool {
        let keys = QUICInitialCrypto.initialSecrets(dcid: header.dcid)
        guard let frames = QUICInitialCrypto.decryptInitial(packet, header: header, keys: keys) else { return false }
        var beginsHello = false
        QUICCryptoFrames.visit(frames) { offset, data in
            // TLS handshake type, uint24 body length, then TLS 1.3's legacy_version.
            if offset == 0, data.count >= 6, data.first == 1, data.dropFirst(4).starts(with: [3, 3]) {
                beginsHello = true
            }
        }
        return beginsHello
    }
}

/// Keeps only the start of the server's Initial-level CRYPTO stream.
/// Retransmitted bytes must agree. Missing offsets never reach the TLS parser.
struct QUICHandshakePrefix {
    private static let limit = 16384
    private var bytes: [UInt8?] = []
    private var conflict = false
    private var end = 0

    var contiguous: [UInt8] {
        conflict ? [] : bytes.prefix(end).compactMap(\.self)
    }

    mutating func addFrames(_ plaintext: [UInt8]) {
        guard !conflict else { return }
        QUICCryptoFrames.visit(plaintext) { offset, data in
            guard offset < Self.limit, !data.isEmpty else { return }
            let slice = data.prefix(Self.limit - offset)
            let required = offset + slice.count
            if required > bytes.count {
                bytes += Array(repeating: nil, count: required - bytes.count)
            }
            for (index, byte) in slice.enumerated() {
                if let old = bytes[offset + index], old != byte {
                    conflict = true
                }
                bytes[offset + index] = byte
            }
        }
        while end < bytes.count, bytes[end] != nil {
            end += 1
        }
    }
}
