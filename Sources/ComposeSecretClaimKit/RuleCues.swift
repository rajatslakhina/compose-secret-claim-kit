/// The words that state each rule. A clause states a rule when its topic is there, one of the cue's phrases is
/// there, and the clause holds no other negation than one
/// just before the phrase or inside it, which turns the statement round.
struct RuleCue: Sendable {
    let rule: SecretRule
    let topic: @Sendable (Scan) -> String.Index?
    let phrases: [String]
    /// Words in the clause's prose that make it state nothing for this cue.
    var excludes: [String] = []
}

enum RuleCues {
    static let all: [RuleCue] = environmentCues + swarmCues + externalCues + encryptionCues + tmpfsCues
        + grantCues + missingCues + contentCues

    static let environmentPhrases = [
        "as an environment variable", "as environment variables", "as an env var", "as env vars",
        "becomes an environment variable", "become environment variables", "becomes an env var",
        "into an environment variable", "into environment variables", "into the environment",
        "into the container's environment", "in the container's environment", "is an environment variable",
        "are environment variables", "is not an environment variable", "are not environment variables",
        "isn't an environment variable", "aren't environment variables", "an environment variable named",
        "is exported as", "is available as $", "are available as $", "exposed as $", "readable as $"
    ]
    static let filePhrases = [
        "as a file", "as files", "is a file", "are files", "as a plain file", "as a read-only file",
        "is mounted as a file", "are mounted as files"
    ]
    /// The value's source, not where it lands: "the secret is read from the `API_KEY` variable".
    static let sourceSide = [
        "from an environment variable", "from the environment", "from environment variables", "from the shell",
        "from your shell", "in your shell", "host environment", "comes from", "read from", "reads the value",
        "taken from", "sourced from", "from a variable", "from the variable", "set in the environment",
        "on the host", "starts out as", "starts as", "host's"
    ]

    static let environmentCues: [RuleCue] = [
        RuleCue(rule: .secretAsEnvironmentVariable, topic: environment, phrases: environmentPhrases,
                excludes: sourceSide + comparisons),
        RuleCue(rule: .secretIsFile, topic: environment, phrases: filePhrases, excludes: sourceSide + comparisons)
    ]

    static let needSwarmPhrases = [
        "only work in swarm", "only works in swarm", "only work with swarm", "only works with swarm",
        "only available in swarm", "only exist in swarm", "need swarm", "needs swarm", "need docker swarm",
        "needs docker swarm", "require swarm", "requires swarm", "require docker swarm", "requires docker swarm",
        "is a swarm feature", "are a swarm feature", "is a swarm-only feature", "are a swarm-only feature",
        "are swarm-only", "is swarm-only", "only in swarm", "only supported in swarm", "only supported with swarm",
        "only supported on swarm"
    ]
    static let withoutSwarmPhrases = [
        "without swarm", "without docker swarm", "outside swarm", "outside of swarm", "without swarm mode",
        "outside swarm mode"
    ]

    static let swarmCues: [RuleCue] = [
        RuleCue(rule: .secretsNeedSwarm, topic: swarm, phrases: needSwarmPhrases, excludes: swarmOnly),
        RuleCue(rule: .secretsWorkWithoutSwarm, topic: swarm, phrases: withoutSwarmPhrases, excludes: swarmOnly)
    ]

    /// What only Swarm gives a secret: "encrypted, tmpfs-backed secrets need Swarm" is true.
    static let swarmOnly = ["encrypted", "encryption", "tmpfs", "tmpfs-backed", "raft", "stack"]

    static let usesExternalPhrases = [
        "will then pick it up", "will pick it up", "picks it up", "pick it up", "reads the secret", "read the secret",
        "uses the secret", "use the secret", "will use the secret", "uses the existing", "use the existing",
        "finds it", "will find it", "uses it", "will use it", "reads it", "will read it", "mounts it",
        "will mount it", "mounts the existing", "can use it", "can read it", "supports"
    ]
    static let refusesExternalPhrases = [
        "refuses", "fails", "unsupported", "needs swarm", "need swarm", "requires swarm", "require swarm",
        "only works with docker stack deploy", "only with docker stack deploy", "errors out", "stops with"
    ]

    static let externalCues: [RuleCue] = [
        RuleCue(rule: .externalWorksWithCompose, topic: external, phrases: usesExternalPhrases,
                excludes: ["swarm", "stack", "manager", "deploy time", "except", "apart from", "other than"]
                    + comparisons),
        RuleCue(rule: .externalNeedsSwarm, topic: external, phrases: refusesExternalPhrases)
    ]

    static let encryptedPhrases = [
        "does not encrypt", "doesn't encrypt", "never encrypts", "encrypts", "encrypt", "is encrypted",
        "are encrypted", "encrypted at rest", "is stored encrypted", "are stored encrypted", "is kept encrypted",
        "are kept encrypted", "is not encrypted", "are not encrypted", "isn't encrypted", "aren't encrypted",
        "stores the secret encrypted", "stores it encrypted", "keeps the secret encrypted", "keeps it encrypted"
    ]
    static let plainPhrases = ["in plain text", "plain text", "plaintext", "unencrypted", "in the clear"]
    /// Encryption is a Swarm (or another tool's) matter: Swarm keeps secrets encrypted in its Raft log.
    static let encryptionElsewhere = ["swarm", "raft", "tmpfs", "in transit", "docker secret", "stack", "manager",
                                      "managers", "task", "tasks"]

    static let encryptionCues: [RuleCue] = [
        RuleCue(rule: .secretEncrypted, topic: plainCompose, phrases: encryptedPhrases, excludes: encryptionElsewhere),
        RuleCue(rule: .secretPlainText, topic: plainCompose, phrases: plainPhrases, excludes: encryptionElsewhere)
    ]

    static let tmpfsPhrases = [
        "on an in-memory tmpfs", "on a tmpfs", "in a tmpfs", "on tmpfs", "in tmpfs", "on an in-memory filesystem",
        "ramfs", "ram disk"
    ]
    static let onDiskPhrases = ["a bind mount of the host file", "a read-only bind mount", "a copied file"]
    /// Swarm does mount secrets on a tmpfs.
    static let tmpfsElsewhere = ["swarm", "raft", "docker secret", "stack", "manager", "managers", "task", "tasks"]

    static let tmpfsCues: [RuleCue] = [
        RuleCue(rule: .secretOnTmpfs, topic: plainCompose, phrases: tmpfsPhrases, excludes: tmpfsElsewhere),
        RuleCue(rule: .secretOnDisk, topic: plainCompose, phrases: onDiskPhrases, excludes: tmpfsElsewhere)
    ]

    static let everyServicePhrases = [
        "available to every service", "available to all services", "available to all the services",
        "available to each service", "all services can read", "all services can use", "every service can read",
        "every service can use", "each service can read", "every service gets", "all services get",
        "gives every service", "give every service", "gives all services", "give all services",
        "shared with every service", "shared with all services", "visible to every service",
        "visible to all services", "every container can read", "all containers can read",
        "all services have access", "every service has access", "every service in the project can",
        "every service in the file can", "all services in the project can", "all services in the file can"
    ]
    static let mustListPhrases = [
        "has to list it", "have to list it", "must list it", "needs to list it", "need to list it",
        "only the services that list", "only services that list", "only the services that name",
        "each service that needs", "must be listed", "has to be listed", "needs to be listed", "need to be listed",
        "lists it under its own", "list it under its own"
    ]

    static let grantCues: [RuleCue] = [
        RuleCue(rule: .declarationGrantsAll, topic: declaration, phrases: everyServicePhrases,
                excludes: ["that lists", "that list", "which lists", "which list", "listing it", "that names it",
                           "that uses it", "that use it", "that needs it", "that need it", "that has it",
                           "that have it", "its own", "their own"]),
        RuleCue(rule: .serviceMustList, topic: kind, phrases: mustListPhrases)
    ]

    static let createdPhrases = [
        "creates an empty", "create an empty", "creates it", "create it", "creates one", "creates the file",
        "create the file", "creates a missing", "create a missing", "create the missing", "creates the missing",
        "mounts an empty", "mount an empty", "an empty secret", "is created", "gets created", "makes an empty",
        "falls back to an empty", "creates a directory", "creates an empty directory", "creates a folder",
        "will create an empty", "will create it"
    ]
    static let failsPhrases = ["fails", "fail", "refuses", "stops with", "errors out", "an error", "exits with",
                               "will error"]
    /// Someone other than compose creates the file: "create it yourself first".
    static let otherCreators = ["you create", "yourself", "by hand", "manually", "a script"]

    static let missingCues: [RuleCue] = [
        RuleCue(rule: .missingFileCreated, topic: missing, phrases: createdPhrases, excludes: otherCreators),
        RuleCue(rule: .missingFileFails, topic: missing, phrases: failsPhrases)
    ]

    static let contentPhrases = [
        "use content", "inline with content", "inlined with content", "write it inline", "accepts content",
        "accept content",
        "takes content", "take content", "supports content", "support content", "can have content",
        "can hold content"
    ]
    static let configsOnlyPhrases = [
        "only for configs", "is for configs", "only configs", "configs only", "only works for configs",
        "only work for configs", "only configs take", "only configs accept"
    ]

    static let contentCues: [RuleCue] = [
        RuleCue(rule: .contentForSecrets, topic: content, phrases: contentPhrases,
                excludes: ["unlike", "whereas", "rather than"]),
        RuleCue(rule: .contentOnlyForConfigs, topic: content, phrases: configsOnlyPhrases)
    ]
}
