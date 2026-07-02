import Foundation
import MatrixNetModel
import Network
import Observation

/// A device discovered on the local network via Bonjour/mDNS: its advertised
/// name and the categorised services it offers.
struct LANDevice: Identifiable, Equatable {
    let name: String
    private(set) var services: [LANServiceDescription]

    var id: String {
        name
    }

    /// The most specific category among the device's services (for its icon).
    var category: LANServiceCategory {
        services.first { $0.category != .other }?.category ?? services.first?.category ?? .other
    }

    mutating func add(_ service: LANServiceDescription) {
        guard !services.contains(where: { $0.rawType == service.rawType }) else { return }
        services.append(service)
    }
}

/// Passively enumerates Bonjour services on the local network with `NWBrowser`,
/// grouping results by device name. Entirely opt-in: nothing runs — and the
/// macOS local-network permission prompt never appears — until `start()` is
/// called from the LAN view after the user enables the feature.
@MainActor
@Observable
final class LANBrowser {
    private(set) var devices: [LANDevice] = []
    private(set) var isBrowsing = false

    private var browsers: [NWBrowser] = []
    private var byName: [String: LANDevice] = [:]

    func start() {
        guard !isBrowsing else { return }
        isBrowsing = true
        byName.removeAll()
        devices = []
        for type in LANServiceCatalog.browsableTypes {
            let browser = NWBrowser(for: .bonjour(type: type, domain: nil), using: .init())
            browser.browseResultsChangedHandler = { [weak self] results, _ in
                Task { @MainActor in self?.apply(results, type: type) }
            }
            browser.start(queue: .main)
            browsers.append(browser)
        }
    }

    func stop() {
        for browser in browsers {
            browser.cancel()
        }
        browsers.removeAll()
        isBrowsing = false
    }

    private func apply(_ results: Set<NWBrowser.Result>, type: String) {
        let description = LANServiceCatalog.describe(type)
        for result in results {
            guard case let .service(name, _, _, _) = result.endpoint else { continue }
            var device = byName[name] ?? LANDevice(name: name, services: [])
            device.add(description)
            byName[name] = device
        }
        devices = byName.values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}
