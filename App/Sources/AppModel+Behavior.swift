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
            evaluateUnsignedProcesses(connections: connections, watchpoints: watchpoints, now: now)
        }
        watchpoints.tickUploads(topApps.map { (app: $0.app.displayName, bytesOut: $0.bytesOut) }, now: now)
    }

    /// The unsigned-process rule: fires for active connections with an
    /// untrusted verdict, and — because verdicts are computed in the background
    /// — remembers apps still awaiting one so a short-lived process's verdict
    /// landing after its connections closed can still alert.
    private func evaluateUnsignedProcesses(
        connections: [Connection], watchpoints: WatchpointController, now: Date
    ) {
        for connection in connections where connection.state == .active {
            guard let path = connection.app.executablePath, !path.isEmpty else { continue }
            if let status = CodeSignatureInspector.status(for: connection.app) {
                pendingSignatureChecks.resolve(key: path)
                guard status.isUntrusted else { continue }
                watchpoints.handle(
                    app: connection.app.displayName,
                    trigger: .unsignedProcess,
                    detail: connection.app.displayName,
                    now: now
                )
            } else {
                pendingSignatureChecks.record(key: path, app: connection.app.displayName, now: now)
            }
        }
        // Verdicts that landed after the process's connections closed.
        for entry in pendingSignatureChecks.entries(now: now) {
            guard let status = CodeSignatureInspector.cachedStatus(forPath: entry.key) else { continue }
            pendingSignatureChecks.resolve(key: entry.key)
            guard status.isUntrusted else { continue }
            watchpoints.handle(app: entry.app, trigger: .unsignedProcess, detail: entry.app, now: now)
        }
    }
}
