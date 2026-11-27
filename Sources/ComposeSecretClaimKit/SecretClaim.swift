/// One thing an answer says, or shows in a compose file, about secrets and configs.
public struct SecretClaim: Sendable, Hashable {
    public enum Kind: Sendable, Hashable {
        /// A general statement, stated as so (`affirmed`) or as not so.
        case rule(SecretRule, affirmed: Bool)
        /// "the password is at `/run/secrets/db_password.txt`": the path stated for a declaration, and the paths
        /// compose mounts it on.
        case path(kind: SecretKind, key: String, stated: String, actual: [String])
        /// "configs are mounted under `/run/configs/<name>`": the default place stated for a kind.
        case place(kind: SecretKind, stated: String)
        /// "`mode: 0400` makes `token` readable only by its owner": whether `uid`, `gid` and `mode` are stated to
        /// take effect for a declaration, whether they do, and for a `mode` written in decimal the bits it sets.
        case ownership(key: String, statedApplies: Bool, honoured: Bool, misread: String?)
        /// A secret or config line in the answer's own compose file.
        case file(SecretFileFinding)
    }

    public let kind: Kind
    /// The sentence the claim was read from, or the file line it rests on.
    public let sentence: String

    public init(kind: Kind, sentence: String) {
        self.kind = kind
        self.sentence = sentence
    }

    /// What makes a later claim the same mistake: the line number of a file claim does not.
    var repeatKey: String {
        switch kind {
        case let .rule(rule, affirmed): "rule:\(rule.rawValue):\(affirmed)"
        case let .path(_, key, stated, _): "path:\(key):\(stated)"
        case let .place(kind, stated): "place:\(kind.rawValue):\(stated)"
        case let .ownership(key, statedApplies, _, _): "mode:\(key):\(statedApplies)"
        case let .file(finding): "file:\(finding.problem.rawValue):\(finding.detail)"
        }
    }
}

/// What one claim came to.
public struct SecretFinding: Sendable, Hashable {
    public enum Severity: Int, Sendable, Hashable, Comparable {
        case holds
        /// Worth a second look: it may be meant, but it rarely does what it looks like.
        case caution
        case wrong

        public static func < (lhs: Severity, rhs: Severity) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    public let claim: SecretClaim
    public let severity: Severity
    /// What is so instead, for a flagged claim.
    public let correction: String?
    /// The same mistake was flagged earlier in the conversation.
    public internal(set) var isRepeated = false

    public init(claim: SecretClaim, severity: Severity, correction: String?) {
        self.claim = claim
        self.severity = severity
        self.correction = correction
    }
}

/// Everything one answer's secret and config claims came to.
public struct SecretReport: Sendable, Hashable {
    public enum Verdict: String, Sendable, Hashable, CaseIterable {
        /// Nothing said about secrets or configs that could be checked.
        case noClaims
        /// Every claim holds.
        case verified
        /// Nothing wrong, but something needs a second look.
        case caution
        /// At least one claim or file line is wrong.
        case wrong
    }

    public let findings: [SecretFinding]
    public let verdict: Verdict

    public init(findings: [SecretFinding]) {
        self.findings = findings
        verdict = switch findings.map(\.severity).max() {
        case nil: .noClaims
        case .holds?: .verified
        case .caution?: .caution
        case .wrong?: .wrong
        }
    }

    /// The findings that need a correction or a second look.
    public var flagged: [SecretFinding] {
        findings.filter { $0.severity >= .caution }
    }

    /// Flagged findings that were already flagged earlier in the conversation.
    public var repeatedCount: Int {
        flagged.filter(\.isRepeated).count
    }

    /// One sentence per flagged finding.
    public var corrections: [String] {
        flagged.compactMap(\.correction)
    }

    public var summary: String {
        let wrong = findings.filter { $0.severity == .wrong }.count
        let caution = findings.filter { $0.severity == .caution }.count
        return "\(verdict.rawValue): \(findings.count) claim(s), \(wrong) wrong, \(caution) caution"
    }
}
