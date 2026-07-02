import Foundation
import MatrixNetModel

/// Persists per-app behavioural profiles as JSON in the shared preferences
/// store. Kept out of SwiftData deliberately — the data is small, set-shaped,
/// and avoids the store's migration/index concerns.
enum BehaviorBaselineStore {
    private static let key = "behavior.profiles"

    private static var defaults: UserDefaults {
        SharedMetricsStore.sharedDefaults ?? .standard
    }

    static func load() -> [String: AppBehaviorProfile] {
        guard let data = defaults.data(forKey: key),
              let profiles = try? JSONDecoder().decode([String: AppBehaviorProfile].self, from: data)
        else { return [:] }
        return profiles
    }

    static func save(_ profiles: [String: AppBehaviorProfile]) {
        guard let data = try? JSONEncoder().encode(profiles) else { return }
        defaults.set(data, forKey: key)
    }
}
