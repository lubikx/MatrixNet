/// Classifies BSD interface names the way the rest of the app reasons about
/// them: tunnels carry VPN/proxy traffic, and `enX` interfaces are the
/// physical (Wi-Fi / wired / USB) internet egress.
public enum NetworkInterfaceClass {
    /// Interface-name prefixes that indicate a tunnel (VPN / TUN-mode proxy).
    public static let tunnelPrefixes = ["utun", "ipsec", "ppp", "tun", "tap"]

    /// Whether the interface is a tunnel (utun/ipsec/ppp/tun/tap).
    public static func isTunnel(_ name: String) -> Bool {
        tunnelPrefixes.contains { name.hasPrefix($0) }
    }

    /// Whether the interface is a physical internet egress. On macOS every
    /// Wi-Fi/Ethernet/USB NIC is `enX`; peer-to-peer radios (awdl/llw),
    /// loopback, and virtual interfaces (bridge/gif/pktap/…) are not egress.
    public static func isPhysicalEgress(_ name: String) -> Bool {
        name.hasPrefix("en") && name.count > 2 && name.dropFirst(2).allSatisfy(\.isNumber)
    }
}
