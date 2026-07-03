import MatrixNetModel
import SwiftUI

struct CaptureSetupOnboardingView: View {
    let state: CaptureOnboardingState
    var headingTitle: LocalizedStringKey = "Packet Capture Setup"
    var headingIcon = "scope"
    var statusDescription: LocalizedStringKey?
    var fallbackSecondaryAction: CaptureOnboardingAction?
    var showsSetupProgress = true
    let perform: (CaptureOnboardingAction) -> Void

    var body: some View {
        let secondaryAction = state.secondaryAction ?? fallbackSecondaryAction

        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Label(headingTitle, systemImage: headingIcon)
                    .font(.title3.weight(.semibold))
                Spacer()
                if showsSetupProgress {
                    Text("Step \(state.stepIndex) of \(state.stepCount)")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }

            if showsSetupProgress {
                progress
            }

            if let statusDescription {
                Text(statusDescription)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text("MatrixNet uses a privileged helper only for packet capture. Monitoring works without it.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if state.primaryAction == .openSystemSettings {
                Label("Approve MatrixNet in Login Items & Extensions, then return here.", systemImage: "gearshape")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if state.isReady {
                Label("Helper ready", systemImage: "checkmark.circle.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(Theme.accent)
            }

            HStack(spacing: 8) {
                Button {
                    perform(state.primaryAction)
                } label: {
                    Label(actionTitle(for: state.primaryAction), systemImage: actionIcon(for: state.primaryAction))
                }
                .buttonStyle(.borderedProminent)
                .tint(Theme.accent)

                if let secondaryAction {
                    Button {
                        perform(secondaryAction)
                    } label: {
                        Label(actionTitle(for: secondaryAction), systemImage: actionIcon(for: secondaryAction))
                    }
                    .buttonStyle(.bordered)
                    // Error recovery (reinstall after a capture failure) reads
                    // differently from a plain setup step.
                    .tint(state.showsErrorRecovery ? Theme.advisory : nil)
                }
            }
        }
        .padding(24)
        .frame(maxWidth: 560, alignment: .leading)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var progress: some View {
        HStack(spacing: 6) {
            ForEach(1 ... state.stepCount, id: \.self) { step in
                Capsule()
                    .fill(step <= state.stepIndex ? Theme.accent : Color.primary.opacity(0.14))
                    .frame(width: step == state.stepIndex ? 28 : 16, height: 5)
                    .accessibilityHidden(true)
            }
        }
    }

    private func actionTitle(for action: CaptureOnboardingAction) -> LocalizedStringKey {
        switch action {
        case .enableHelper: "Install helper"
        case .openSystemSettings: "Approve in System Settings"
        case .startCapture: "Start capture"
        case .stopCapture: "Stop capture"
        case .reinstallHelper: "Reinstall helper"
        }
    }

    private func actionIcon(for action: CaptureOnboardingAction) -> String {
        switch action {
        case .enableHelper: "puzzlepiece.extension"
        case .openSystemSettings: "gearshape"
        case .startCapture: "play.fill"
        case .stopCapture: "stop.fill"
        case .reinstallHelper: "arrow.clockwise"
        }
    }
}
