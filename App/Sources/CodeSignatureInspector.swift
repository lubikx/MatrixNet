import Foundation
import MatrixNetModel
import Security

/// Reads a binary's code signature via the Security framework and classifies its
/// trust. Evaluation is **expensive** — `SecStaticCodeCheckValidity` re-hashes
/// the whole binary, which measured over a second for a large app — so it never
/// runs on the calling (main) thread: `status(for:)` returns the cached value or
/// `nil` and kicks off a background evaluation whose result lands in the cache
/// for the next tick/render. This mirrors `AppIconResolver`.
///
/// Purely advisory: MatrixNet reports what it finds, never blocks. The
/// classification decision itself lives in the pure `CodeSignatureClassifier`;
/// this type only gathers the raw facts.
@MainActor
enum CodeSignatureInspector {
    private static var cache: [String: CodeSignatureStatus] = [:]
    private static var inFlight: Set<String> = []

    /// The signature status for an app, or `nil` when its executable path is
    /// unknown or not yet evaluated. Never blocks: a cache miss schedules a
    /// background evaluation and returns `nil` until it completes.
    static func status(for app: AppIdentity) -> CodeSignatureStatus? {
        guard let path = app.executablePath, !path.isEmpty else { return nil }
        if let cached = cache[path] { return cached }
        guard !inFlight.contains(path) else { return nil }
        inFlight.insert(path)
        Task.detached(priority: .utility) {
            let result = evaluate(path)
            await MainActor.run {
                inFlight.remove(path)
                // Only cache a definitive answer. A `nil` result (the binary
                // could not be read — e.g. deleted after exec) is left uncached
                // so it is retried rather than frozen as a misleading "Signed".
                if let result { cache[path] = result }
            }
        }
        return nil
    }

    /// The cached verdict for an executable path, if its background evaluation
    /// has completed. Pure cache read — never schedules work. Lets the pending
    /// unsigned-process re-check consume verdicts for apps whose connections
    /// (and `AppIdentity`) are already gone.
    static func cachedStatus(forPath path: String) -> CodeSignatureStatus? {
        cache[path]
    }

    /// Gathers raw signing facts for one binary and classifies them. Runs off the
    /// main thread. Returns `nil` when the binary cannot be read at all.
    nonisolated private static func evaluate(_ path: String) -> CodeSignatureStatus? {
        var staticCode: SecStaticCode?
        let url = URL(fileURLWithPath: path) as CFURL
        guard SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return nil
        }

        // Validity check reveals unsigned binaries (errSecCSUnsigned).
        let validity = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil)
        if validity == errSecCSUnsigned { return .unsigned }

        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) ==
            errSecSuccess,
            let dictionary = info as? [String: Any] else {
            return nil
        }

        let flags = (dictionary[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        // kSecCodeSignatureAdhoc (CSCommon.h) — not surfaced as a Swift symbol.
        let adhocFlag: UInt32 = 0x0002
        let isAdHoc = flags & adhocFlag != 0
        let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String

        // Short-circuit the anchor checks in precedence order so a platform
        // binary (the common case) pays one requirement check, not three.
        if isAdHoc { return .adHoc }
        if satisfies(code, "anchor apple") { return .platform }
        if satisfies(
            code,
            "anchor apple generic and "
                + "certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
        ) { return .appStore }
        if satisfies(
            code,
            "anchor apple generic and "
                + "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
                + "certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        ) { return .developerID }

        let facts = CodeSignatureFacts(
            isSigned: validity == errSecSuccess || teamID != nil,
            isAdHoc: false,
            isPlatform: false,
            isAppStore: false,
            isDeveloperID: false,
            teamID: teamID
        )
        return CodeSignatureClassifier.classify(facts)
    }

    /// Whether the code satisfies a designated-requirement string.
    nonisolated private static func satisfies(_ code: SecStaticCode, _ requirementText: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementText as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), requirement) == errSecSuccess
    }
}

extension CodeSignatureStatus {
    /// A short, localizable label for the inspector.
    var label: String {
        switch self {
        case .unsigned: String(localized: "Unsigned")
        case .adHoc: String(localized: "Ad-hoc signed")
        case .platform: String(localized: "Apple system")
        case .appStore: String(localized: "Mac App Store")
        case .developerID: String(localized: "Developer ID")
        case .unknown: String(localized: "Signed (unrecognized)")
        }
    }
}
