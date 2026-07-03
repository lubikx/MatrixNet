public enum PacketQuickFilter: String, CaseIterable, Sendable, Equatable {
    case all
    case dns
    case tls
    case http
    case quic
    case tcp
    case udp

    public func matches(protocolPath: [String], summary: String, processName _: String) -> Bool {
        switch self {
        case .all:
            return true
        case .dns, .tls, .http, .quic, .tcp, .udp:
            let family = rawValue
            if protocolPath.contains(where: { $0.lowercased().contains(family) }) {
                return true
            }

            let lowercasedSummary = summary.lowercased()
            switch self {
            case .http:
                return lowercasedSummary.contains("http/")
            case .quic:
                return lowercasedSummary.contains("quic") || lowercasedSummary.contains("http/3")
            case .all, .dns, .tls, .tcp, .udp:
                return false
            }
        }
    }
}
