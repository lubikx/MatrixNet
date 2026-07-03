public enum CaptureHelperAvailability: Sendable, Equatable {
    case notRegistered
    case requiresApproval
    case enabled
}

public enum CaptureOnboardingAction: String, Sendable, Equatable {
    case enableHelper
    case openSystemSettings
    case startCapture
    case stopCapture
    case reinstallHelper
}

public struct CaptureOnboardingState: Sendable, Equatable {
    public let stepIndex: Int
    public let stepCount: Int
    public let primaryAction: CaptureOnboardingAction
    public let secondaryAction: CaptureOnboardingAction?
    public let isReady: Bool
    public let showsErrorRecovery: Bool

    public init(
        stepIndex: Int,
        stepCount: Int,
        primaryAction: CaptureOnboardingAction,
        secondaryAction: CaptureOnboardingAction?,
        isReady: Bool,
        showsErrorRecovery: Bool
    ) {
        self.stepIndex = stepIndex
        self.stepCount = stepCount
        self.primaryAction = primaryAction
        self.secondaryAction = secondaryAction
        self.isReady = isReady
        self.showsErrorRecovery = showsErrorRecovery
    }
}

public enum CaptureOnboardingStateBuilder {
    public static func build(
        helper: CaptureHelperAvailability,
        isCapturing: Bool,
        hasError: Bool
    ) -> CaptureOnboardingState {
        let base: CaptureOnboardingState = switch helper {
        case .notRegistered:
            CaptureOnboardingState(
                stepIndex: 1,
                stepCount: 3,
                primaryAction: .enableHelper,
                secondaryAction: nil,
                isReady: false,
                showsErrorRecovery: false
            )
        case .requiresApproval:
            CaptureOnboardingState(
                stepIndex: 2,
                stepCount: 3,
                primaryAction: .openSystemSettings,
                secondaryAction: .startCapture,
                isReady: false,
                showsErrorRecovery: false
            )
        case .enabled:
            CaptureOnboardingState(
                stepIndex: 3,
                stepCount: 3,
                primaryAction: isCapturing ? .stopCapture : .startCapture,
                secondaryAction: nil,
                isReady: true,
                showsErrorRecovery: false
            )
        }

        guard hasError, base.primaryAction != .reinstallHelper else { return base }
        return CaptureOnboardingState(
            stepIndex: base.stepIndex,
            stepCount: base.stepCount,
            primaryAction: base.primaryAction,
            secondaryAction: .reinstallHelper,
            isReady: base.isReady,
            showsErrorRecovery: true
        )
    }
}
