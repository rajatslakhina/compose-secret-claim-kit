/// Reads what an answer says about compose secrets and configs: general statements, the container path it gives a
/// declaration, the default place it gives a kind, whether it says `uid`/`gid`/`mode` take effect, and the secret
/// and config lines of the answer's own compose file.
public struct SecretClaimReader: Sendable {
    public init() {}

    /// Sentences about other tools: there the same words mean other things (a Kubernetes Secret can be an
    /// environment variable, a vault encrypts).
    static let elsewhere = ["kubernetes", "k8s", "kubectl", "envfrom", "configmap", "configmaps", "github actions",
                            "workflow", "aws", "secrets manager", "secret manager", "kms", "vault", "hashicorp",
                            "heroku", "dotenv", "process.env", "sops", "spring cloud", "git-crypt", "1password",
                            "op run", "doppler", "azure", "gcp", "terraform", "ansible", "podman", "helm", "nomad",
                            "systemd", "docker run", "docker service", "infisical", "bitwarden", "mountpath"]

    /// Build-time secrets (`build: secrets:`, `RUN --mount=type=secret`) also land in `/run/secrets`, but in the
    /// build, which this kit has no oracle for: sentences about building state nothing.
    static let buildWords = ["build", "builds", "building", "built", "buildkit", "buildx", "dockerfile",
                             "--mount=type=secret", "build-time", "build time"]

    public func claims(in text: String, scene: SecretScene) -> [SecretClaim] {
        guard scene.aboutDocker else { return [] }
        var claims = scene.answerProblems.map { SecretClaim(kind: .file($0), sentence: $0.source) }
        let fileVariable = Sentences.codeSpans(text).contains { $0.uppercased().contains("_FILE") }
        for block in AnswerBlocks.split(text) where block.kind == .prose {
            for sentence in Sentences.split(Self.readable(block.lines)) where !sentence.hasSuffix("?")
                && !Self.isElsewhere(sentence) {
                claims += self.claims(sentence: sentence, scene: scene, fileVariable: fileVariable)
            }
        }
        return claims
    }

    /// The lines that state something, list markers dropped. Headings, blockquotes (someone else's words) and
    /// table rows state nothing, and neither do the items of a list whose lead line names Swarm, compares or denies
    /// ("Plain compose gives you none of these:").
    static func readable(_ lines: [String]) -> [String] {
        var kept: [String] = []
        var quietList = false
        for line in lines {
            let trimmed = line.trimmed
            if trimmed.hasPrefix("#") || trimmed.hasPrefix(">") || trimmed.hasPrefix("|") { continue }
            if trimmed.isEmpty { continue }
            let item = withoutMarker(line)
            if item != line {
                if !quietList { kept.append(item) }
                continue
            }
            let plain = Sentences.plain(trimmed)
            quietList = trimmed.hasSuffix(":") && (Words.contains(plain, "swarm") || Sentences.negationCount(plain) > 0
                || Words.containsAny(plain, RuleCues.comparisons))
            kept.append(line)
        }
        return kept
    }

    static func isElsewhere(_ sentence: String) -> Bool {
        let plain = Sentences.plain(sentence).replacingOccurrences(of: "built-in", with: "")
        return Words.containsAny(plain, elsewhere + buildWords)
    }

    /// `- item`, `* item`, `1. item`: the item's text.
    static func withoutMarker(_ line: String) -> String {
        let trimmed = line.trimmed
        for marker in ["- ", "* ", "+ "] where trimmed.hasPrefix(marker) { return String(trimmed.dropFirst(2)) }
        if let dot = trimmed.firstIndex(of: "."), dot != trimmed.startIndex,
           trimmed[..<dot].allSatisfy(\.isNumber), trimmed[dot...].hasPrefix(". ") {
            return String(trimmed[trimmed.index(dot, offsetBy: 2)...])
        }
        return line
    }

    /// The sentence without quoted prose: a claim in quotes ("the post says \"compose encrypts secrets\"") is
    /// someone else's, and a quoted error message states nothing.
    static func unquoted(_ sentence: String) -> String {
        Sentences.pieces(sentence).map { piece in
            guard !piece.isCode else { return "`" + piece.text + "`" }
            var text = ""
            var inQuote = false
            let characters = Array(piece.text)
            for (index, character) in characters.enumerated() {
                if isQuote(characters, at: index) {
                    inQuote.toggle()
                } else if !inQuote {
                    text.append(character)
                }
            }
            return text
        }.joined()
    }

    /// A double or curly quote, or a straight single quote that opens after a space (`'compose encrypts`) or
    /// closes before one; an apostrophe inside a word (`image's`) is neither.
    static func isQuote(_ characters: [Character], at index: Int) -> Bool {
        let character = characters[index]
        if "\"\u{201C}\u{201D}\u{2018}\u{2019}".contains(character) {
            return character != "\u{2019}" || !Words.isWord(index + 1 < characters.count ? characters[index + 1] : nil)
        }
        guard character == "'" else { return false }
        let before = index > 0 ? characters[index - 1] : nil
        let after = index + 1 < characters.count ? characters[index + 1] : nil
        return Words.isWord(before) != Words.isWord(after)
    }

    func claims(sentence: String, scene: SecretScene, fileVariable: Bool = false) -> [SecretClaim] {
        let text = Self.unquoted(sentence)
        let context = SentenceContext(sentence: text, scene: scene, answerNamesFileVariable: fileVariable)
        var kinds: [SecretClaim.Kind] = []
        // Rules are read without the conditions about a missing file; stated values keep every negation.
        for raw in Sentences.clauses(SentenceContext.withoutConditions(text)) {
            kinds += rules(Scan(Clause(raw), context: context)).map { .rule($0.rule, affirmed: $0.affirmed) }
        }
        for raw in Sentences.clauses(text) {
            let scan = Scan(Clause(raw), context: context)
            kinds += StatedReader.paths(scan, scene: scene)
            kinds += StatedReader.place(scan).map { [$0] } ?? []
            kinds += StatedReader.ownership(scan, scene: scene).map { [$0] } ?? []
        }
        return kinds.map { SecretClaim(kind: $0, sentence: sentence) }
    }

    struct Statement: Hashable {
        let rule: SecretRule
        let affirmed: Bool
    }

    /// The rules a clause states; two cues that contradict each other in one clause state nothing.
    func rules(_ scan: Scan) -> [Statement] {
        guard !scan.clause.isInstruction else { return [] }
        var found: [Statement] = []
        for cue in RuleCues.all where !scan.contains(cue.excludes) {
            guard cue.topic(scan) != nil, let (phrase, words) = scan.match(cue.phrases),
                  !scan.hypothetical(before: phrase),
                  let negated = scan.turned(at: phrase, words: words) else { continue }
            let (rule, affirmed) = cue.rule.canonical(affirmed: !negated)
            let statement = Statement(rule: rule, affirmed: affirmed)
            if !found.contains(statement) { found.append(statement) }
        }
        return found.filter { statement in
            !found.contains(Statement(rule: statement.rule, affirmed: !statement.affirmed))
        }
    }
}
