/// Broad categories of Bonjour/mDNS services seen on a local network, used to
/// give discovered devices a friendly icon and grouping.
public enum LANServiceCategory: String, Sendable, Equatable {
    case media
    case printer
    case computer
    case smartHome
    case storage
    case other
}

/// A described Bonjour service type: its friendly label, category, and the raw
/// DNS-SD type string it came from.
public struct LANServiceDescription: Sendable, Equatable {
    public let rawType: String
    public let label: String
    public let category: LANServiceCategory
}

/// Maps DNS-SD service types to friendly labels/categories, and lists the types
/// worth browsing for. Pure and data-driven so it is fully testable; the actual
/// `NWBrowser` discovery is a thin app-side wrapper.
public enum LANServiceCatalog {
    private static let table: [String: (label: String, category: LANServiceCategory)] = [
        "_airplay._tcp": ("AirPlay", .media),
        "_raop._tcp": ("AirPlay Audio", .media),
        "_googlecast._tcp": ("Chromecast", .media),
        "_spotify-connect._tcp": ("Spotify Connect", .media),
        "_ipp._tcp": ("Printer (IPP)", .printer),
        "_ipps._tcp": ("Printer (IPPS)", .printer),
        "_printer._tcp": ("Printer (LPR)", .printer),
        "_pdl-datastream._tcp": ("Printer (Raw)", .printer),
        "_scanner._tcp": ("Scanner", .printer),
        "_ssh._tcp": ("SSH", .computer),
        "_sftp-ssh._tcp": ("SFTP", .computer),
        "_rfb._tcp": ("Screen Sharing (VNC)", .computer),
        "_companion-link._tcp": ("Apple Continuity", .computer),
        "_device-info._tcp": ("Device Info", .computer),
        "_homekit._tcp": ("HomeKit", .smartHome),
        "_hap._tcp": ("HomeKit Accessory", .smartHome),
        "_matter._tcp": ("Matter", .smartHome),
        "_smb._tcp": ("File Sharing (SMB)", .storage),
        "_afpovertcp._tcp": ("File Sharing (AFP)", .storage),
        "_nfs._tcp": ("File Sharing (NFS)", .storage),
        "_adisk._tcp": ("Time Machine", .storage)
    ]

    /// The service types MatrixNet browses for on the local network.
    public static var browsableTypes: [String] {
        table.keys.sorted()
    }

    /// A friendly description for a DNS-SD service type.
    public static func describe(_ rawType: String) -> LANServiceDescription {
        if let entry = table[rawType] {
            return LANServiceDescription(rawType: rawType, label: entry.label, category: entry.category)
        }
        // Strip the "_name._proto" wrapping for a readable fallback label.
        let name = rawType
            .split(separator: ".").first.map(String.init)?
            .replacingOccurrences(of: "_", with: "") ?? rawType
        return LANServiceDescription(rawType: rawType, label: name.isEmpty ? rawType : name, category: .other)
    }
}
