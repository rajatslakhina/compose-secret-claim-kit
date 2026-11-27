/// What the conversation shows that decides where its secrets and configs land: the compose file and the
/// variables compose substitutes.
public struct SecretScene: Sendable, Hashable {
    /// The last compose file shown.
    public internal(set) var project: SecretProject?
    var variables = Variables()
    /// The conversation is about Docker at all.
    public internal(set) var aboutDocker = false
    /// The conversation deploys with Swarm (`docker stack deploy`), where `external` secrets work.
    public internal(set) var swarm = false
    /// The question or an earlier turn (not the answer itself) deploys with Swarm.
    public internal(set) var swarmContext = false
    /// Problems in the answer's own last compose file, without lines the question already showed (an answer quotes
    /// the broken file to explain it).
    var answerProblems: [SecretFileFinding] = []

    public init() {}

    /// The names of the files the declarations read (`db_password.txt`).
    var sourceFiles: Set<String> {
        var names: Set<String> = []
        for declaration in project?.declarations ?? [] {
            if case let .file(path) = declaration.source { names.insert(StatedReader.basename(path)) }
        }
        return names
    }
}

enum BlockKind: Equatable {
    case compose
    case env
    case shell
    case other
    case prose
}

enum SceneReader {
    static func kind(of block: AnswerBlock, after prose: String) -> BlockKind {
        guard case let .code(info) = block.kind else { return .prose }
        let topLevel = block.lines.filter { $0.first.map { !$0.isWhitespace } == true }
        let foreign = ["apiVersion:", "kind:", "jobs:", "on:", "steps:"]
        if topLevel.contains(where: { line in foreign.contains { line.hasPrefix($0) } }) { return .other }
        if SecretProject.looksLikeCompose(block.text) { return .compose }
        if ["env", "dotenv"].contains(String(info.prefix { !" :{".contains($0) })) || info.contains(".env")
            || (EnvFile.looksLikeEnvFile(block.lines) && prose.contains(".env")) {
            return .env
        }
        return .shell
    }

    static func classify(_ text: String) -> [(block: AnswerBlock, kind: BlockKind)] {
        var previous = ""
        return AnswerBlocks.split(text).map { block in
            let kind = kind(of: block, after: previous)
            if kind == .prose { previous = block.lines.last { !$0.trimmed.isEmpty }?.folded ?? "" }
            return (block, kind)
        }
    }

    static let dockerWords = ["docker", "compose", "container", "containers", "docker-compose", "/run/secrets"]
    static let swarmWords = ["stack deploy", "docker stack"]

    static func read(answer: String, context: String, earlier: SecretScene?) -> SecretScene {
        let answerBlocks = classify(answer)
        let contextBlocks = classify(context)
        var scene = SecretScene()
        scene.variables = variables(contextBlocks + answerBlocks, earlier: earlier?.variables ?? Variables())
        let projects = { (blocks: [(block: AnswerBlock, kind: BlockKind)]) -> [SecretProject] in
            blocks.filter { $0.kind == .compose }.compactMap { block in
                if case let .project(project) = SecretProject.read(block.block.text, variables: scene.variables) {
                    return project
                }
                return nil
            }
        }
        let answerProjects = projects(answerBlocks)
        scene.project = (projects(contextBlocks) + answerProjects).last ?? earlier?.project
        let folded = Sentences.plain(answer + "\n" + context)
        scene.swarmContext = earlier?.swarm == true || Words.containsAny(Sentences.plain(context), swarmWords)
        scene.swarm = scene.swarmContext || Words.containsAny(folded, swarmWords)
        let quoted = Set(contextBlocks.filter { $0.kind != .prose }.flatMap(\.block.lines).map(\.trimmed))
        scene.answerProblems = (answerProjects.last?.problems ?? []).filter { finding in
            !quoted.contains(finding.source) && !(scene.swarm && finding.problem == .externalWithoutSwarm)
        }
        let showsCompose = (contextBlocks + answerBlocks).contains { $0.kind == .compose }
        scene.aboutDocker = earlier?.aboutDocker == true || showsCompose || Words.containsAny(folded, dockerWords)
        return scene
    }

    static func variables(_ blocks: [(block: AnswerBlock, kind: BlockKind)], earlier: Variables) -> Variables {
        var variables = earlier
        for (block, kind) in blocks {
            if kind == .env {
                for (name, value) in EnvFile.parse(block.lines) { variables.dotEnv[name] = value }
            } else if kind == .shell {
                let exports = block.lines.map(\.trimmed).filter { $0.hasPrefix("export ") }
                for (name, value) in EnvFile.parse(exports) { variables.shell[name] = value }
            }
        }
        return variables
    }
}
