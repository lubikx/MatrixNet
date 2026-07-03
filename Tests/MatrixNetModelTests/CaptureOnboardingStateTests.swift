import Testing
@testable import MatrixNetModel

@Suite("CaptureOnboardingState")
struct CaptureOnboardingStateTests {
    @Test("not registered helper prompts installation")
    func notRegisteredPromptsHelperInstall() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .notRegistered,
            isCapturing: false,
            hasError: false
        )

        #expect(state == CaptureOnboardingState(
            stepIndex: 1,
            stepCount: 3,
            primaryAction: .enableHelper,
            secondaryAction: nil,
            isReady: false,
            showsErrorRecovery: false
        ))
    }

    @Test("helper awaiting approval opens System Settings and allows start retry")
    func requiresApprovalOpensSystemSettings() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .requiresApproval,
            isCapturing: false,
            hasError: false
        )

        #expect(state == CaptureOnboardingState(
            stepIndex: 2,
            stepCount: 3,
            primaryAction: .openSystemSettings,
            secondaryAction: .startCapture,
            isReady: false,
            showsErrorRecovery: false
        ))
    }

    @Test("enabled idle helper is ready to start capture")
    func enabledIdleStartsCapture() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .enabled,
            isCapturing: false,
            hasError: false
        )

        #expect(state == CaptureOnboardingState(
            stepIndex: 3,
            stepCount: 3,
            primaryAction: .startCapture,
            secondaryAction: nil,
            isReady: true,
            showsErrorRecovery: false
        ))
    }

    @Test("active capture is ready and can be stopped")
    func activeCaptureStopsCapture() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .enabled,
            isCapturing: true,
            hasError: false
        )

        #expect(state == CaptureOnboardingState(
            stepIndex: 3,
            stepCount: 3,
            primaryAction: .stopCapture,
            secondaryAction: nil,
            isReady: true,
            showsErrorRecovery: false
        ))
    }

    @Test("error state offers helper reinstall recovery")
    func errorStateOffersReinstallRecovery() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .notRegistered,
            isCapturing: false,
            hasError: true
        )

        #expect(state.secondaryAction == .reinstallHelper)
        #expect(state.showsErrorRecovery)
    }

    @Test("approval error replaces start retry with helper reinstall recovery")
    func approvalErrorReplacesStartRetryWithReinstallRecovery() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .requiresApproval,
            isCapturing: false,
            hasError: true
        )

        #expect(state.primaryAction == .openSystemSettings)
        #expect(state.secondaryAction == .reinstallHelper)
        #expect(state.showsErrorRecovery)
    }

    @Test("enabled error offers helper reinstall recovery")
    func enabledErrorOffersReinstallRecovery() {
        let state = CaptureOnboardingStateBuilder.build(
            helper: .enabled,
            isCapturing: false,
            hasError: true
        )

        #expect(state.primaryAction == .startCapture)
        #expect(state.secondaryAction == .reinstallHelper)
        #expect(state.showsErrorRecovery)
    }
}
