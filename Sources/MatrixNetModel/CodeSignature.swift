/// The trust class of a networking process's code signature. Passive audit
/// context — MatrixNet never blocks — so a user can see, for example, that an
/// *unsigned* binary is talking to the network.
public enum CodeSignatureStatus: String, Sendable, Equatable {
    /// No code signature at all.
    case unsigned
    /// Ad-hoc signed (a bare cdhash, no identity) — locally built, not a real
    /// distribution identity.
    case adHoc
    /// An Apple platform binary (part of macOS).
    case platform
    /// Distributed through the Mac App Store.
    case appStore
    /// Signed with a Developer ID (typically notarized, direct distribution).
    case developerID
    /// Signed, but none of the above categories matched.
    case unknown

    /// Whether this is a weak/absent identity worth surfacing as a concern —
    /// an unsigned or ad-hoc binary making network connections.
    public var isUntrusted: Bool {
        self == .unsigned || self == .adHoc
    }
}

/// The raw signing facts read from a binary, decoupled from the classification
/// so the decision logic is pure and testable without the Security framework.
public struct CodeSignatureFacts: Sendable, Equatable {
    public let isSigned: Bool
    public let isAdHoc: Bool
    public let isPlatform: Bool
    public let isAppStore: Bool
    public let isDeveloperID: Bool
    public let teamID: String?

    public init(
        isSigned: Bool,
        isAdHoc: Bool,
        isPlatform: Bool,
        isAppStore: Bool,
        isDeveloperID: Bool,
        teamID: String?
    ) {
        self.isSigned = isSigned
        self.isAdHoc = isAdHoc
        self.isPlatform = isPlatform
        self.isAppStore = isAppStore
        self.isDeveloperID = isDeveloperID
        self.teamID = teamID
    }
}

/// Maps raw signing facts to a trust class, in strict precedence order.
public enum CodeSignatureClassifier {
    public static func classify(_ facts: CodeSignatureFacts) -> CodeSignatureStatus {
        guard facts.isSigned else { return .unsigned }
        if facts.isAdHoc { return .adHoc }
        if facts.isPlatform { return .platform }
        if facts.isAppStore { return .appStore }
        if facts.isDeveloperID { return .developerID }
        return .unknown
    }
}
