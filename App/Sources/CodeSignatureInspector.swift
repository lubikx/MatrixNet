import Foundation
import MatrixNetModel
import Security

/// Reads a binary's code signature via the Security framework and classifies its
/// trust. Results are cached by executable path (a binary at a path is stable
/// within a session) behind a lock, so the synchronous UI callers never re-run
/// the (relatively costly) static-code evaluation for the same process.
///
/// Purely advisory: MatrixNet reports what it finds, never blocks. The
/// classification decision itself lives in the pure `CodeSignatureClassifier`;
/// this type only gathers the raw facts.
enum CodeSignatureInspector {
    private final class Cache: @unchecked Sendable {
        private let lock = NSLock()
        private var byPath: [String: CodeSignatureStatus] = [:]

        func value(for path: String, compute: (String) -> CodeSignatureStatus) -> CodeSignatureStatus {
            lock.lock()
            if let cached = byPath[path] {
                lock.unlock()
                return cached
            }
            lock.unlock()
            let result = compute(path)
            lock.lock()
            byPath[path] = result
            lock.unlock()
            return result
        }
    }

    private static let cache = Cache()

    /// The signature status for an app, or `nil` when its executable path is
    /// unknown (e.g. another user's process we can't read).
    static func status(for app: AppIdentity) -> CodeSignatureStatus? {
        guard let path = app.executablePath, !path.isEmpty else { return nil }
        return cache.value(for: path, compute: evaluate)
    }

    /// Gathers raw signing facts for one binary and classifies them.
    private static func evaluate(_ path: String) -> CodeSignatureStatus {
        var staticCode: SecStaticCode?
        let url = URL(fileURLWithPath: path) as CFURL
        guard SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess,
              let code = staticCode else {
            return .unknown
        }

        // Validity check reveals unsigned binaries (errSecCSUnsigned).
        let validity = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 0), nil)
        if validity == errSecCSUnsigned { return .unsigned }

        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) ==
            errSecSuccess,
            let dictionary = info as? [String: Any] else {
            return .unknown
        }

        let flags = (dictionary[kSecCodeInfoFlags as String] as? UInt32) ?? 0
        // kSecCodeSignatureAdhoc (CSCommon.h) — not surfaced as a Swift symbol.
        let adhocFlag: UInt32 = 0x0002
        let isAdHoc = flags & adhocFlag != 0
        let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String

        let facts = CodeSignatureFacts(
            isSigned: validity == errSecSuccess || teamID != nil || isAdHoc,
            isAdHoc: isAdHoc,
            isPlatform: satisfies(code, "anchor apple"),
            isAppStore: satisfies(
                code,
                "anchor apple generic and "
                    + "certificate leaf[field.1.2.840.113635.100.6.1.9] exists"
            ),
            isDeveloperID: satisfies(
                code,
                "anchor apple generic and "
                    + "certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
                    + "certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
            ),
            teamID: teamID
        )
        return CodeSignatureClassifier.classify(facts)
    }

    /// Whether the code satisfies a designated-requirement string.
    private static func satisfies(_ code: SecStaticCode, _ requirementText: String) -> Bool {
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
        case .unknown: String(localized: "Signed")
        }
    }
}
