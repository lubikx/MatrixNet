import Foundation
import MatrixNetModel

/// Per-app behavioural baseline and anomaly scoring — the groundwork for
/// spotting an app that suddenly talks to a new network operator or port.
extension AppModel {
    /// Scores each active connection against its app's behavioural baseline
    /// (seen ASNs and destination ports), remembers any anomalies for the
    /// Inspector, then folds the observation into the baseline. Throttled save.
    func updateBehaviorBaseline(connections: [Connection], now: Date) {
        let learningWindow: TimeInterval = 900
        for connection in connections where connection.state == .active {
            let address = connection.fiveTuple.destination.address
            guard address.scope == .global else { continue }
            let app = connection.app.displayName
            let asn = ASN.info(for: address)?.number
            let port = connection.fiveTuple.destination.port
            let profile = behaviorProfiles[app]

            let anomalies = AnomalyScorer.evaluate(
                asn: asn, port: port, profile: profile, now: now, learningWindow: learningWindow
            )
            if !anomalies.isEmpty {
                var existing = behaviorAnomaliesByApp[app] ?? []
                for anomaly in anomalies where !existing.contains(anomaly) {
                    existing.append(anomaly)
                }
                behaviorAnomaliesByApp[app] = existing
            }

            // Only well-known ports carry signal; ephemeral source-side ports are
            // noise and would bloat the persisted profile (thousands for P2P/WebRTC).
            var updated = profile ?? AppBehaviorProfile(app: app, firstSeen: now)
            let before = (updated.asns.count, updated.ports.count)
            updated.record(asn: asn, port: port < 49152 ? port : nil)
            if (updated.asns.count, updated.ports.count) != before || profile == nil {
                behaviorProfilesDirty = true
            }
            behaviorProfiles[app] = updated
        }
        if behaviorProfilesDirty, now.timeIntervalSince(lastBehaviorSave) >= 60 {
            lastBehaviorSave = now
            behaviorProfilesDirty = false
            let snapshot = behaviorProfiles
            Task.detached(priority: .utility) { BehaviorBaselineStore.save(snapshot) }
        }
    }

    /// Behavioural anomalies observed for an app this session (empty when none).
    func behaviorAnomalies(forApp app: String) -> [BehaviorAnomaly] {
        behaviorAnomaliesByApp[app] ?? []
    }

    /// Feeds the current connections' facts to the watchpoint engine: threat and
    /// Tor-exit hits, and unsigned processes making connections. Cheap-guarded so
    /// nothing is computed unless a rule listens.
    func evaluateWatchpoints(connections: [Connection], threats: [Connection]) {
        guard let watchpoints else { return }
        let now = Date()
        if watchpoints.hasEnabledRule(for: .threatConnection) {
            for connection in threats {
                watchpoints.handle(
                    app: connection.app.displayName,
                    trigger: .threatConnection,
                    detail: connection.remoteHostname ?? connection.fiveTuple.destination.address.description,
                    now: now
                )
            }
        }
        if watchpoints.hasEnabledRule(for: .torExit) {
            for connection in connections
                where connection.state == .active
                && Threat.isTorExit(connection.fiveTuple.destination.address) {
                watchpoints.handle(
                    app: connection.app.displayName,
                    trigger: .torExit,
                    detail: connection.remoteHostname ?? connection.fiveTuple.destination.address.description,
                    now: now
                )
            }
        }
        if watchpoints.hasEnabledRule(for: .unsignedProcess) {
            for connection in connections
                where connection.state == .active
                && CodeSignatureInspector.status(for: connection.app)?.isUntrusted == true {
                watchpoints.handle(
                    app: connection.app.displayName,
                    trigger: .unsignedProcess,
                    detail: connection.app.displayName,
                    now: now
                )
            }
        }
        watchpoints.tickUploads(topApps.map { (app: $0.app.displayName, bytesOut: $0.bytesOut) }, now: now)
    }
}
