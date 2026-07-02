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
    /// Set when browsing cannot proceed — typically the local-network permission
    /// was denied — so the view can stop spinning "Looking for devices…".
    private(set) var failed = false

    private var browsers: [NWBrowser] = []
    /// The current set of service names per browsed type. Each browse callback
    /// delivers the *full* result set for its type, so we replace (not append)
    /// and rebuild the device list — devices that go offline drop out.
    private var namesByType: [String: Set<String>] = [:]

    func start() {
        guard !isBrowsing else { return }
        isBrowsing = true
        failed = false
        namesByType.removeAll()
        devices = []
        for type in LANServiceCatalog.browsableTypes {
            let browser = NWBrowser(for: .bonjour(type: type, domain: nil), using: .init())
            browser.browseResultsChangedHandler = { [weak self] results, _ in
                Task { @MainActor in self?.apply(results, type: type) }
            }
            browser.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in self?.handle(state) }
            }
            browser.start(queue: .main)
            browsers.append(browser)
        }
    }

    /// A browser that fails (e.g. denied local-network access) marks the whole
    /// session failed so the view can surface it instead of spinning forever.
    private func handle(_ state: NWBrowser.State) {
        if case .failed = state { failed = true }
    }

    func stop() {
        for browser in browsers {
            browser.cancel()
        }
        browsers.removeAll()
        isBrowsing = false
        failed = false
    }

    private func apply(_ results: Set<NWBrowser.Result>, type: String) {
        // Ignore late callbacks from browsers cancelled by stop().
        guard isBrowsing else { return }
        let names = Set(results.compactMap { result -> String? in
            guard case let .service(name, _, _, _) = result.endpoint else { return nil }
            return name
        })
        namesByType[type] = names.isEmpty ? nil : names
        rebuildDevices()
    }

    /// Rebuilds the grouped device list from the per-type name sets.
    private func rebuildDevices() {
        var byName: [String: LANDevice] = [:]
        for (type, names) in namesByType {
            let description = LANServiceCatalog.describe(type)
            for name in names {
                var device = byName[name] ?? LANDevice(name: name, services: [])
                device.add(description)
                byName[name] = device
            }
        }
        devices = byName.values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }
}
