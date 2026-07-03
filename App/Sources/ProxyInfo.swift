import CFNetwork
import Foundation
import MatrixNetModel
import SystemConfiguration

/// App-level proxy/tunnel recognition. Reads the system proxy settings (so a
/// connection whose remote *is* the configured proxy can be flagged) and detects
/// whether the system's default route is a tunnel (e.g. Loon/Surge in TUN mode,
/// which carries all internet traffic without setting a system proxy), then
/// exposes the pure `ProxyDetector`/`TunnelProcess` decisions to the UI.
///
/// Lookups are synchronous and called from the table body; the detector is
/// swapped atomically under a lock when the settings are refreshed.
enum ProxyInfo {
    private final class Storage: @unchecked Sendable {
        private let lock = NSLock()
        private var detector: ProxyDetector
        private var systemTunneled: Bool
        init(_ detector: ProxyDetector, systemTunneled: Bool) {
            self.detector = detector
            self.systemTunneled = systemTunneled
        }

        func routesThroughProxy(_ remote: Endpoint) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return detector.routesThroughProxyOrTunnel(remote, systemTunneled: systemTunneled)
        }

        func replace(with detector: ProxyDetector, systemTunneled: Bool) {
            lock.lock()
            self.detector = detector
            self.systemTunneled = systemTunneled
            lock.unlock()
        }

        var isSystemTunneled: Bool {
            lock.lock()
            defer { lock.unlock() }
            return systemTunneled
        }
    }

    private static let storage = Storage(
        ProxyDetector(proxyEndpoints: systemProxyEndpoints()),
        systemTunneled: defaultRouteIsTunnel()
    )

    /// Whether traffic to `remote` is routed through a configured/known proxy or
    /// the system tunnel (TUN-mode VPN/proxy carrying all internet traffic).
    static func routesThroughProxy(_ remote: Endpoint) -> Bool {
        storage.routesThroughProxy(remote)
    }

    /// Whether a process is a VPN/tunnel carrier (it relays other apps' traffic).
    static func isTunnel(_ processName: String) -> Bool {
        TunnelProcess.isTunnel(processName)
    }

    /// Whether the system's default route currently egresses through a tunnel
    /// (TUN-mode VPN/proxy). The basis for DNS-leak detection.
    static var isSystemTunneled: Bool {
        storage.isSystemTunneled
    }

    /// Serialises proxy/route re-reads off the caller's thread: the
    /// routing-socket lookup inside `defaultRouteIsTunnel()` blocks up to its
    /// receive timeout when a reply goes missing, which must never stall the
    /// per-second main-actor tick.
    private static let refreshQueue = DispatchQueue(
        label: "com.matrixreligio.matrixnet.proxy-refresh", qos: .utility
    )

    /// Re-reads the system proxy settings and default-route tunnel state
    /// (safe to call periodically so toggling the VPN/proxy is reflected).
    /// Runs synchronously; prefer `refreshAsync()` from the main actor — the
    /// route lookup can block briefly (bounded by its receive timeout).
    static func refresh() {
        storage.replace(
            with: ProxyDetector(proxyEndpoints: systemProxyEndpoints()),
            systemTunneled: defaultRouteIsTunnel()
        )
    }

    /// `refresh()` hopped onto a background queue, so a slow routing-socket
    /// reply can't stall the caller.
    static func refreshAsync() async {
        await withCheckedContinuation { continuation in
            refreshQueue.async {
                refresh()
                continuation.resume()
            }
        }
    }

    /// Whether internet-bound traffic egresses through a tunnel interface
    /// (utun/ipsec/ppp/tun/tap) — i.e. a TUN-mode VPN/proxy is carrying it, even
    /// though no system HTTP/SOCKS proxy is set.
    ///
    /// Checks two signals: the global default route's `PrimaryInterface` (an
    /// NE-style full tunnel like Loop/Surge sets this to `utunN`), and a
    /// `route get` to a public address (a manual split-default tool installs
    /// `0.0.0.0/1` over `utun` without touching the default route, so only the
    /// route lookup sees it). Either being a tunnel means we're tunnelled.
    private static func defaultRouteIsTunnel() -> Bool {
        if let egress = RouteResolver.egressInterface(forIPv4: "1.1.1.1"),
           NetworkInterfaceClass.isTunnel(egress) {
            return true
        }
        guard let store = SCDynamicStoreCreate(nil, "com.matrixreligio.matrixnet" as CFString, nil, nil),
              let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let primary = global["PrimaryInterface"] as? String else { return false }
        return NetworkInterfaceClass.isTunnel(primary)
    }

    /// Reads the HTTP/HTTPS/SOCKS proxies from the system network settings,
    /// keeping those whose host is a literal IP we can match remotes against.
    private static func systemProxyEndpoints() -> [Endpoint] {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return []
        }
        var endpoints: [Endpoint] = []
        func add(enable: CFString, host: CFString, port: CFString) {
            guard settings[enable as String] as? Int == 1,
                  let hostString = settings[host as String] as? String,
                  let address = IPAddress(hostString),
                  let portNumber = settings[port as String] as? Int,
                  portNumber > 0, portNumber <= 65535 else { return }
            endpoints.append(Endpoint(address: address, port: UInt16(portNumber)))
        }
        add(enable: kCFNetworkProxiesHTTPEnable, host: kCFNetworkProxiesHTTPProxy, port: kCFNetworkProxiesHTTPPort)
        add(enable: kCFNetworkProxiesHTTPSEnable, host: kCFNetworkProxiesHTTPSProxy, port: kCFNetworkProxiesHTTPSPort)
        add(enable: kCFNetworkProxiesSOCKSEnable, host: kCFNetworkProxiesSOCKSProxy, port: kCFNetworkProxiesSOCKSPort)
        return endpoints
    }
}
