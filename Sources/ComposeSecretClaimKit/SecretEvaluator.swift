/// Judges claims: rules against what compose does, a stated path against the paths compose mounts, a stated place
/// against the default one, stated ownership against the source, file lines by what compose does with them.
struct SecretEvaluator {
    func judge(_ claim: SecretClaim) -> SecretFinding {
        let holds: Bool
        switch claim.kind {
        case let .rule(rule, affirmed):
            holds = affirmed == rule.holds
        case let .path(_, _, stated, actual):
            holds = actual.contains(StatedReader.normalized(stated))
        case let .place(kind, stated):
            holds = StatedReader.directory(of: stated) == (kind == .secret ? "/run/secrets" : "")
        case let .ownership(_, statedApplies, honoured, misread):
            // Saying a decimal `mode: 400` restricts the file states a mode it does not set (it is `0620`).
            holds = statedApplies == honoured && !(statedApplies && misread != nil)
        case let .file(finding):
            return SecretFinding(claim: claim, severity: finding.problem.isWrong ? .wrong : .caution,
                                 correction: Wording.file(finding))
        }
        return SecretFinding(claim: claim, severity: holds ? .holds : .wrong,
                             correction: holds ? nil : Wording.correction(claim.kind))
    }
}

/// Reads an answer's claims about compose secrets and configs and judges each against what plain `docker compose`
/// does and the compose file the conversation shows.
public struct SecretClaimChecker: Sendable {
    public let reader: SecretClaimReader

    public init() {
        reader = SecretClaimReader()
    }

    /// What the answer and its context (the question, earlier turns) show.
    public func scene(for text: String, context: String = "") -> SecretScene {
        SceneReader.read(answer: text, context: context, earlier: nil)
    }

    public func claims(in text: String, context: String = "") -> [SecretClaim] {
        reader.claims(in: text, scene: scene(for: text, context: context))
    }

    public func judge(_ claim: SecretClaim) -> SecretFinding {
        SecretEvaluator().judge(claim)
    }

    public func check(_ text: String, context: String = "") -> SecretReport {
        check(text, context: context, earlier: nil).report
    }

    func check(_ text: String, context: String, earlier: SecretScene?) -> (report: SecretReport, scene: SecretScene) {
        let scene = SceneReader.read(answer: text, context: context, earlier: earlier)
        let findings = reader.claims(in: text, scene: scene).map(SecretEvaluator().judge)
        return (SecretReport(findings: findings), scene)
    }
}

/// Checks the answers of one conversation in turn: a compose file or `.env` shown in an earlier answer still counts
/// for a later one, and a mistake stated again after it was flagged is marked as repeated.
public actor SecretLedger {
    public struct Statistics: Sendable, Hashable {
        public var reviews = 0
        public var claims = 0
        public var flagged = 0
        public var repeated = 0
    }

    public nonisolated let checker: SecretClaimChecker
    public private(set) var statistics = Statistics()
    private var scene: SecretScene?
    private var flaggedBefore: Set<String> = []

    public init(checker: SecretClaimChecker = SecretClaimChecker()) {
        self.checker = checker
    }

    public func review(_ text: String, context: String = "") -> SecretReport {
        let (report, scene) = checker.check(text, context: context, earlier: scene)
        self.scene = scene
        let findings = report.findings.map { finding in
            var marked = finding
            if finding.severity >= .caution, flaggedBefore.contains(finding.claim.repeatKey) {
                marked.isRepeated = true
            }
            return marked
        }
        let marked = SecretReport(findings: findings)
        flaggedBefore.formUnion(marked.flagged.map(\.claim.repeatKey))
        statistics.reviews += 1
        statistics.claims += marked.findings.count
        statistics.flagged += marked.flagged.count
        statistics.repeated += marked.repeatedCount
        return marked
    }

    /// Starts a new conversation.
    public func forget() {
        scene = nil
        flaggedBefore = []
    }
}
