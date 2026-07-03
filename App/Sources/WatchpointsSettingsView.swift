import MatrixNetModel
import SwiftUI

/// Editor for user watchpoint rules: when a passive signal fires for a process,
/// notify, save a flight recording, or run a Shortcut.
struct WatchpointsSettings: View {
    @Environment(WatchpointController.self) private var controller

    var body: some View {
        @Bindable var controller = controller
        VStack(alignment: .leading, spacing: 10) {
            if controller.rules.isEmpty {
                ContentUnavailableView {
                    Label("No Watchpoints", systemImage: "bell.badge")
                } description: {
                    Text("""
                    Add a rule to be alerted — or run your own automation — when MatrixNet \
                    observes something worth watching.
                    """)
                }
                .frame(maxWidth: .infinity, minHeight: 180)
            } else {
                ScrollView {
                    VStack(spacing: 10) {
                        ForEach($controller.rules) { $rule in
                            WatchpointRow(rule: $rule) { remove(rule) }
                        }
                    }
                }
                .frame(minHeight: 240, maxHeight: 460)
            }
            HStack {
                Menu {
                    Section {
                        ForEach(WatchpointTemplate.allCases, id: \.rawValue) { template in
                            Button {
                                addRule(from: template)
                            } label: {
                                Text(templateMenuLabel(template))
                            }
                        }
                    } header: {
                        Text("Template")
                    }
                } label: {
                    Label("Add Watchpoint", systemImage: "plus")
                }
                Spacer()
                Text("Passive and advisory — MatrixNet never blocks traffic.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func remove(_ rule: Watchpoint) {
        controller.rules.removeAll { $0.id == rule.id }
    }

    private func addRule(from template: WatchpointTemplate) {
        var rule = template.makeRule(id: UUID())
        rule.name = localizedRuleName(for: template)
        controller.rules.append(rule)
    }

    private func localizedRuleName(for template: WatchpointTemplate) -> String {
        switch template {
        case .custom: String(localized: "New watchpoint")
        case .threatConnection, .torExit, .dnsLeak, .unsignedProcess, .highUpload:
            templateTitle(template)
        }
    }

    private func templateMenuLabel(_ template: WatchpointTemplate) -> LocalizedStringKey {
        switch template {
        case .threatConnection: "Threat connection"
        case .torExit: "Tor exit"
        case .dnsLeak: "DNS leak"
        case .unsignedProcess: "Unsigned process"
        case .highUpload: "High upload"
        case .custom: "Custom watchpoint"
        }
    }

    private func templateTitle(_ template: WatchpointTemplate) -> String {
        switch template {
        case .threatConnection: String(localized: "Threat connection")
        case .torExit: String(localized: "Tor exit")
        case .dnsLeak: String(localized: "DNS leak")
        case .unsignedProcess: String(localized: "Unsigned process")
        case .highUpload: String(localized: "High upload")
        case .custom: String(localized: "Custom watchpoint")
        }
    }
}

/// One editable rule card.
private struct WatchpointRow: View {
    @Binding var rule: Watchpoint
    let onDelete: () -> Void

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Toggle("", isOn: $rule.enabled).labelsHidden()
                    TextField("Name", text: $rule.name).textFieldStyle(.roundedBorder)
                    Button(role: .destructive, action: onDelete) {
                        Image(systemName: "trash")
                    }
                    .buttonStyle(.borderless)
                }
                HStack {
                    Text("When").foregroundStyle(.secondary).font(.callout)
                    Picker("", selection: $rule.trigger) {
                        ForEach(WatchpointTrigger.allCases, id: \.self) { trigger in
                            Text(triggerLabel(trigger)).tag(trigger)
                        }
                    }
                    .labelsHidden()
                    if rule.trigger == .highUpload {
                        TextField(
                            "MB/min",
                            value: Binding(
                                get: { rule.uploadThresholdMbPerMin ?? 10 },
                                set: { rule.uploadThresholdMbPerMin = $0 }
                            ),
                            format: .number
                        )
                        .frame(width: 60).textFieldStyle(.roundedBorder)
                        Text("MB/min").foregroundStyle(.secondary).font(.caption)
                    }
                }
                HStack {
                    Text("For").foregroundStyle(.secondary).font(.callout)
                    TextField(
                        String(localized: "Any process"),
                        text: Binding(
                            get: { rule.appScope ?? "" },
                            set: { rule.appScope = $0.isEmpty ? nil : $0 }
                        )
                    )
                    .textFieldStyle(.roundedBorder)
                }
                HStack {
                    Text("Then").foregroundStyle(.secondary).font(.callout)
                    Picker("", selection: $rule.action) {
                        ForEach(WatchpointAction.allCases, id: \.self) { action in
                            Text(actionLabel(action)).tag(action)
                        }
                    }
                    .labelsHidden()
                    if rule.action == .runShortcut {
                        TextField(
                            String(localized: "Shortcut name"),
                            text: Binding(
                                get: { rule.shortcutName ?? "" },
                                set: { rule.shortcutName = $0.isEmpty ? nil : $0 }
                            )
                        )
                        .textFieldStyle(.roundedBorder)
                    }
                }
            }
            .padding(4)
        }
    }

    private func triggerLabel(_ trigger: WatchpointTrigger) -> String {
        switch trigger {
        case .threatConnection: String(localized: "connects to a threat address")
        case .torExit: String(localized: "connects to a Tor exit")
        case .newCountry: String(localized: "reaches a new country")
        case .unsignedProcess: String(localized: "is unsigned and connects")
        case .dnsLeak: String(localized: "leaks cleartext DNS")
        case .highUpload: String(localized: "uploads faster than")
        }
    }

    private func actionLabel(_ action: WatchpointAction) -> String {
        switch action {
        case .notify: String(localized: "notify me")
        case .saveRecording: String(localized: "save a recording")
        case .runShortcut: String(localized: "run Shortcut")
        }
    }
}
