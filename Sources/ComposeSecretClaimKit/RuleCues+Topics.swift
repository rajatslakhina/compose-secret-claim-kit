/// Where each rule's topic starts in a clause.
extension RuleCues {
    static let secretWords = ["secret", "secrets", "secret's"]
    static let configWords = ["configs", "a config", "each config", "every config", "the config object",
                              "config object", "configs'"]
    static let declarationWords = ["declare", "declared", "declaring", "declaration", "top-level", "top level",
                                   "define", "defined", "defining"]
    /// Swarm's own secrets: `docker secret create` makes them and Swarm needs them.
    static let swarmObjects = ["docker secret", "external", "created with"]
    /// A comparison states the other side.
    static let comparisons = ["instead of", "rather than", "unlike", "as opposed to", "whereas", "compared to"]

    /// Where the clause names a secret: the word (not inside a path) or a declared secret key in code.
    static func secretPosition(_ scan: Scan) -> String.Index? {
        [scan.wordPosition(of: secretWords), scan.code { scan.context.secretKeys.contains($0) }].compactMap { $0 }.min()
    }

    /// Where the clause names a config: the word (not inside a path) or a declared config key in code.
    static func configPosition(_ scan: Scan) -> String.Index? {
        [scan.wordPosition(of: configWords), scan.code { scan.context.configKeys.contains($0) }].compactMap { $0 }.min()
    }

    /// The clause is about a secret or a config.
    static func kind(_ scan: Scan) -> String.Index? {
        [secretPosition(scan), configPosition(scan)].compactMap { $0 }.min()
    }

    /// Where the value lands. A `*_FILE` variable names the file an image reads, and a clause that names the
    /// `environment:` source is about where the value comes from.
    static func environment(_ scan: Scan) -> String.Index? {
        guard !scan.context.fileVariable,
              !scan.codes.contains(where: { $0.code.trimmed.hasPrefix("environment") }) else { return nil }
        return kind(scan)
    }

    /// Swarm, outside a statement about Swarm's own secrets.
    static func swarm(_ scan: Scan) -> String.Index? {
        guard Words.contains(scan.plain, "swarm"), scan.anyPosition(of: swarmObjects) == nil,
              !scan.context.swarmContext else { return nil }
        return kind(scan)
    }

    /// An `external` secret (or one made with `docker secret create`) said of plain compose, in a conversation that
    /// does not deploy with Swarm.
    static func external(_ scan: Scan) -> String.Index? {
        let context = scan.context
        guard context.external || scan.anyPosition(of: ["external"]) != nil, !context.stackDeploy,
              !context.swarmConversation, Words.contains(scan.plain, "compose") else { return nil }
        return scan.plain.startIndex
    }

    /// A secret or config outside a Swarm conversation: encryption and tmpfs are Swarm's there.
    static func plainCompose(_ scan: Scan) -> String.Index? {
        let context = scan.context
        return context.swarmConversation || context.swarmSentence || context.comparison ? nil : kind(scan)
    }

    static func declaration(_ scan: Scan) -> String.Index? {
        guard scan.anyPosition(of: declarationWords) != nil else { return nil }
        return kind(scan)
    }

    /// A missing source file: the secret, or the file a declaration reads (`db_password.txt`).
    static func missing(_ scan: Scan) -> String.Index? {
        // Another tool creates the file: "`make db-password` creates it".
        let tool = scan.codes.contains { code in
            ["make ", "./", "bash ", "sh ", "openssl ", "echo "].contains { code.code.trimmed.hasPrefix($0) }
        }
        guard scan.context.missing, !tool else { return nil }
        let file = scan.code { scan.context.sourceFiles.contains(StatedReader.basename($0)) }
        return [kind(scan), file].compactMap { $0 }.min()
    }

    /// `content:` said of a secret; a clause that also names a config is about the config, unless it compares the
    /// two ("just like a config").
    static func content(_ scan: Scan) -> String.Index? {
        guard scan.anyPosition(of: ["content", "content:"]) != nil,
              let secret = secretPosition(scan) else { return nil }
        let config = configPosition(scan) != nil || Words.contains(scan.plain, "config")
        if config, !Words.contains(scan.plain, "like a config") { return nil }
        return secret
    }
}
