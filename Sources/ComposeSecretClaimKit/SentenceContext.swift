/// What a whole sentence says that a clause of it may lean on.
struct SentenceContext: Sendable {
    /// The sentence speaks of a missing source file ("if `db_password.txt` doesn't exist").
    var missing = false
    /// The sentence names a Swarm secret made with `docker secret create`.
    var external = false
    /// The sentence names `docker stack deploy`, where Swarm secrets do work.
    var stackDeploy = false
    /// The sentence names a `*_FILE` variable: it is about the file an image reads, not a variable holding the value.
    var fileVariable = false
    /// The conversation deploys with Swarm (`docker stack deploy`): external secrets and encryption are Swarm's there.
    var swarmConversation = false
    /// The question or an earlier turn deploys with Swarm: "your secrets need Swarm" is true there.
    var swarmContext = false
    /// The sentence names Swarm or its store: encryption and tmpfs statements in it are about Swarm.
    var swarmSentence = false
    /// The sentence compares ("unlike", "instead of"): its statements are about the other side.
    var comparison = false
    /// The secret keys and the config keys the conversation declares.
    var secretKeys: Set<String> = []
    var configKeys: Set<String> = []
    /// The file names (`db_password.txt`) the declarations read from.
    var sourceFiles: Set<String> = []

    /// Conditions about a missing file: removed before the sentence is read (their negation states nothing),
    /// remembered as `missing`.
    static let missingConditions = ["doesn't exist yet", "does not exist yet", "doesn't exist", "does not exist",
                                    "isn't there", "is not there", "is missing", "are missing", "goes missing",
                                    "is absent", "isn't present", "is not present", "haven't created",
                                    "have not created", "hasn't been created", "has not been created"]

    init(sentence: String, scene: SecretScene, answerNamesFileVariable: Bool = false) {
        let declarations = scene.project?.declarations ?? []
        secretKeys = Set(declarations.filter { $0.kind == .secret }.map(\.key))
        configKeys = Set(declarations.filter { $0.kind == .config }.map(\.key))
        sourceFiles = scene.sourceFiles
        swarmConversation = scene.swarm
        swarmContext = scene.swarmContext
        fileVariable = answerNamesFileVariable
            || Sentences.codeSpans(sentence).contains { $0.uppercased().contains("_FILE") }
        let plain = Sentences.plain(sentence)
        swarmSentence = Words.containsAny(plain, ["swarm", "raft", "docker secret", "stack deploy", "docker stack"])
        comparison = Words.containsAny(plain, RuleCues.comparisons)
        missing = Words.containsAny(plain, Self.missingConditions + ["missing"])
        external = Words.contains(plain, "docker secret create") && !Words.contains(plain, "swarm")
        stackDeploy = Words.containsAny(plain, ["stack deploy", "docker stack"])
    }

    /// The sentence without the conditions about a missing file.
    static func withoutConditions(_ sentence: String) -> String {
        var text = sentence.replacingOccurrences(of: "\u{2019}", with: "'")
        for condition in missingConditions {
            while let range = text.range(of: condition, options: .caseInsensitive) {
                text.removeSubrange(range)
            }
        }
        return text
    }
}
