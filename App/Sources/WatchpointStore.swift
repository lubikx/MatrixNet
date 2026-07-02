import Foundation
import MatrixNetModel

/// Persists the watchpoint rule list as JSON in the shared preferences store.
enum WatchpointStore {
    private static let key = "watchpoints.rules"

    private static var defaults: UserDefaults {
        SharedMetricsStore.sharedDefaults ?? .standard
    }

    static func load() -> [Watchpoint] {
        guard let data = defaults.data(forKey: key),
              let rules = try? JSONDecoder().decode([Watchpoint].self, from: data) else { return [] }
        return rules
    }

    static func save(_ rules: [Watchpoint]) {
        guard let data = try? JSONEncoder().encode(rules) else { return }
        defaults.set(data, forKey: key)
    }
}
