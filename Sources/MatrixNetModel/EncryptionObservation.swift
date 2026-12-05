import Foundation

/// Negotiated transport algorithms. Direction names refer to protocol roles, not packet direction on the Mac.
public struct CipherNegotiation: Equatable, Hashable, Sendable {
    public let protocolName: String
    public let clientCipher: String
    public let serverCipher: String
    public let keyExchange: String?
    public let evidence: String

    public init(
        protocolName: String,
        clientCipher: String,
        serverCipher: String,
        keyExchange: String?,
        evidence: String
    ) {
        self.protocolName = protocolName
        self.clientCipher = clientCipher
        self.serverCipher = serverCipher
        self.keyExchange = keyExchange
        self.evidence = evidence
    }
}

public struct EncryptionObservation: Identifiable, Equatable, Sendable {
    public let id: UUID
    public var appName: String
    public let endpoint: Endpoint
    public let interfaceName: String?
    public var hostname: String?
    public var negotiation: CipherNegotiation?

    public init(
        id: UUID = UUID(),
        appName: String,
        endpoint: Endpoint,
        hostname: String? = nil,
        negotiation: CipherNegotiation? = nil,
        interfaceName: String? = nil
    ) {
        self.id = id
        self.appName = appName
        self.endpoint = endpoint
        self.interfaceName = interfaceName
        self.hostname = hostname
        self.negotiation = negotiation
    }
}
