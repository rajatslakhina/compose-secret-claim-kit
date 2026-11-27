/// Reads what a clause states about one declaration or one kind: the container path it gives a declaration, the
/// default place it gives secrets or configs, and whether `uid`, `gid` and `mode` take effect.
enum StatedReader {
    /// Directories an answer may give as the default place, written without a placeholder.
    static let directories = ["/run/secrets", "/run/configs", "/var/run/secrets", "/secrets", "/configs",
                              "/etc/secrets", "/var/secrets", "/run/config", "/config"]
    /// A path the clause puts on the host, not in the container.
    static let hostWords = ["host", "on your machine", "your laptop", "locally", "next to the compose file",
                            "in your project", "in the project"]
    /// Phrases that say the fields take effect; one with its own negation ("has no effect") says they do not.
    static let appliesPhrases = [
        "makes no difference", "has no effect", "have no effect", "does nothing", "do nothing", "readable only by",
        "only readable by", "is readable only", "applies to", "apply to", "applied", "restricts", "takes effect",
        "take effect", "changes the owner", "changes the mode", "locks it", "only user", "only the owner",
        "only its owner", "only root"
    ]
    /// Applies-phrases that state a narrow permission: for a decimal `mode` they state one it does not set.
    static let restrictivePhrases = ["readable only by", "only readable by", "is readable only", "restricts",
                                     "locks it", "only user", "only the owner", "only its owner", "only root"]
    static let ignoredPhrases = ["ignores", "ignore", "ignored", "is dropped", "are dropped"]
    /// The clause is about what a program does with the file, not where compose puts it.
    static let usageWords = ["opening", "opens", "open", "tries to open", "looks for", "is looking for", "expects",
                             "copies", "copy", "entrypoint", "the app", "your app", "application", "script", "program"]

    /// A container path in inline code: absolute and one word.
    static func isPath(_ code: String) -> Bool {
        code.hasPrefix("/") && code.count > 1 && !code.contains { " =:*,".contains($0) }
    }

    /// `/run/secrets/<name>`, `/run/secrets/`, `/run/secrets`: a place, not one declaration's path. Another
    /// directory with a trailing `/` (`/etc/nginx/conf.d/`) is where one file goes, not a default place.
    static func isPlace(_ code: String) -> Bool {
        let directory = code.hasSuffix("/") ? String(code.dropLast()) : code
        return code.contains("<") || code.contains("{") || directories.contains(directory)
    }

    /// `/var/run` is a link to `/run` in the usual images.
    static func normalized(_ path: String) -> String {
        path.hasPrefix("/var/run/") ? String(path.dropFirst(4)) : path
    }

    static func basename(_ path: String) -> String {
        guard let slash = path.lastIndex(of: "/") else { return path }
        return String(path[path.index(after: slash)...])
    }

    /// The name without its extension: `db_password.txt` is `db_password`.
    static func stem(_ name: String) -> String {
        guard let dot = name.firstIndex(of: "."), dot != name.startIndex else { return name }
        return String(name[..<dot])
    }

    /// "Inside the container the password is at `/run/secrets/db_password.txt`": each container path the clause
    /// gives a declaration the file shows, found by the path's last part (the key, the key with an extension, the
    /// `name:` or a grant's target) or, failing that, by the one key the clause names in code.
    static func paths(_ scan: Scan, scene: SecretScene) -> [SecretClaim.Kind] {
        guard let project = scene.project, scan.negations == 0, !scan.clause.isInstruction, !scan.context.comparison,
              !scan.contains(hostWords + usageWords) else { return [] }
        let sources = Set(project.declarations.compactMap { declaration -> String? in
            if case let .file(path) = declaration.source { return path }
            return nil
        })
        var kinds: [SecretClaim.Kind] = []
        for span in scan.codes {
            let stated = span.code.trimmed
            guard isPath(stated), !isPlace(stated), !sources.contains(stated),
                  !scan.hypothetical(before: span.range.lowerBound),
                  let declaration = declaration(for: stated, project: project) else { continue }
            let mine = { (grants: [SecretGrant]) in
                grants.filter { $0.kind == declaration.kind && $0.key == declaration.key }.map(\.path)
            }
            let service = mine(service(scan, project: project)?.grants ?? [])
            kinds.append(.path(kind: declaration.kind, key: declaration.key, stated: stated,
                               actual: service.isEmpty ? mine(project.grants) : service))
        }
        return kinds
    }

    /// The one service the clause names ("the `worker` container").
    static func service(_ scan: Scan, project: SecretProject) -> SecretService? {
        let named = project.services.filter { service in
            scan.codes.contains { $0.code.trimmed == service.name }
                || Words.containsAny(scan.plain, [service.name.folded + " container", service.name.folded + " service"])
        }
        return named.count == 1 ? named[0] : nil
    }

    /// The declaration a stated path is about, by the path's last part: the key, the `name:`, a grant's target, or
    /// (for a path under `/run/`) the key with an extension (`db_password.txt`, the host file's name).
    static func declaration(for path: String, project: SecretProject) -> SecretDeclaration? {
        let base = basename(path)
        let matches = project.declarations.filter { declaration in
            let mine = project.grants.filter { $0.kind == declaration.kind && $0.key == declaration.key }
            guard !mine.isEmpty else { return false }
            return base == declaration.key || base == declaration.name
                || (path.hasPrefix("/run/") && stem(base) == declaration.key)
                || mine.contains { basename($0.path) == base }
        }
        return matches.count == 1 ? matches[0] : nil
    }

    /// "Compose mounts every config under `/run/configs/<name>`": the default place a clause gives one kind.
    static func place(_ scan: Scan) -> SecretClaim.Kind? {
        guard scan.negations == 0, !scan.clause.isInstruction else { return nil }
        let secret = RuleCues.secretPosition(scan) != nil
        let config = RuleCues.configPosition(scan) != nil
        guard secret != config,
              let span = scan.codes.first(where: { isPath($0.code.trimmed) && isPlace($0.code.trimmed) }),
              !scan.hypothetical(before: span.range.lowerBound) else { return nil }
        return .place(kind: secret ? .secret : .config, stated: span.code.trimmed)
    }

    /// The directory a stated place names: `/run/secrets/<name>` is `/run/secrets`, `/<name>` the root (`""`).
    static func directory(of stated: String) -> String {
        var path = normalized(stated)
        let last = basename(path)
        if last.contains("<") || last.contains("{") { path.removeLast(last.count) }
        while path.hasSuffix("/") { path.removeLast() }
        return path
    }

    /// "`mode: 0400` makes `token` readable only by its owner": whether a clause says a grant's `uid`, `gid` and
    /// `mode` take effect, for the one key in code that has a grant writing them.
    static func ownership(_ scan: Scan, scene: SecretScene) -> SecretClaim.Kind? {
        guard let project = scene.project, !scan.clause.isInstruction, !scan.context.swarmConversation,
              !scan.context.swarmSentence else { return nil }
        let fields = ["mode", "uid", "gid"]
        let topical = scan.codes.contains { code in fields.contains { code.code.trimmed.hasPrefix($0) } }
            || scan.anyPosition(of: fields + ["permissions", "owner"]) != nil
        let writing = project.grants.filter(\.writesOwnership)
        let named = Set(scan.codes.map(\.code.trimmed).filter { key in writing.contains { $0.key == key } })
        guard topical, named.count == 1, let key = named.first,
              let grant = writing.first(where: { $0.key == key }),
              let honoured = project.declaration(grant.kind, key)?.source.honoursOwnership else { return nil }
        let applies = scan.match(appliesPhrases)
        let ignored = scan.match(ignoredPhrases)
        guard (applies == nil) != (ignored == nil), let (position, phrase) = applies ?? ignored,
              !scan.hypothetical(before: position), let negated = scan.turned(at: position, words: phrase)
        else { return nil }
        let restrictive = applies.map { restrictivePhrases.contains($0.phrase) } == true
        return .ownership(key: key, statedApplies: (applies != nil) != negated, honoured: honoured,
                          misread: restrictive ? grant.decimalModeBits : nil)
    }
}
