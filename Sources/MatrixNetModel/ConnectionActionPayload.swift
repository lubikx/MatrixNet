import Foundation

public struct ConnectionActionPayload: Sendable, Equatable {
    public let appName: String
    public let remoteHost: String
    public let remoteIP: String
    public let remotePort: UInt16
    public let endpointText: String
    public let packetSearchQuery: String
}

public enum ConnectionActionPayloadBuilder {
    public static func build(
        appName: String,
        remoteHost: String?,
        remoteIP: String,
        remotePort: UInt16
    ) -> ConnectionActionPayload {
        let trimmedHost = remoteHost?.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayHost = if let trimmedHost, !trimmedHost.isEmpty {
            trimmedHost
        } else {
            remoteIP
        }

        return ConnectionActionPayload(
            appName: appName,
            remoteHost: displayHost,
            remoteIP: remoteIP,
            remotePort: remotePort,
            endpointText: "\(displayHost):\(remotePort)",
            packetSearchQuery: "\(appName) \(displayHost)"
        )
    }
}
