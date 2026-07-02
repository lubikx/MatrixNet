import Testing
@testable import MatrixNetModel

@Suite("CodeSignatureClassifier")
struct CodeSignatureClassifierTests {
    private func facts(
        signed: Bool = true,
        adHoc: Bool = false,
        platform: Bool = false,
        appStore: Bool = false,
        developerID: Bool = false,
        teamID: String? = nil
    ) -> CodeSignatureFacts {
        CodeSignatureFacts(
            isSigned: signed,
            isAdHoc: adHoc,
            isPlatform: platform,
            isAppStore: appStore,
            isDeveloperID: developerID,
            teamID: teamID
        )
    }

    @Test("unsigned wins over everything")
    func unsigned() {
        #expect(CodeSignatureClassifier.classify(facts(signed: false)) == .unsigned)
        // Even if stray flags are set, an unsigned binary is unsigned.
        #expect(CodeSignatureClassifier.classify(facts(signed: false, developerID: true)) == .unsigned)
    }

    @Test("ad-hoc is distinguished from real signing")
    func adHoc() {
        #expect(CodeSignatureClassifier.classify(facts(adHoc: true)) == .adHoc)
    }

    @Test("Apple platform binaries are recognised")
    func platform() {
        #expect(CodeSignatureClassifier.classify(facts(platform: true)) == .platform)
    }

    @Test("App Store and Developer ID are recognised, in that precedence")
    func distribution() {
        #expect(CodeSignatureClassifier.classify(facts(appStore: true)) == .appStore)
        #expect(CodeSignatureClassifier.classify(facts(developerID: true, teamID: "4DUQGD879H")) == .developerID)
    }

    @Test("signed but unclassified is unknown")
    func unknown() {
        #expect(CodeSignatureClassifier.classify(facts()) == .unknown)
    }

    @Test("only unsigned and ad-hoc are treated as untrusted")
    func trust() {
        #expect(CodeSignatureStatus.unsigned.isUntrusted)
        #expect(CodeSignatureStatus.adHoc.isUntrusted)
        #expect(!CodeSignatureStatus.platform.isUntrusted)
        #expect(!CodeSignatureStatus.appStore.isUntrusted)
        #expect(!CodeSignatureStatus.developerID.isUntrusted)
        #expect(!CodeSignatureStatus.unknown.isUntrusted)
    }
}
