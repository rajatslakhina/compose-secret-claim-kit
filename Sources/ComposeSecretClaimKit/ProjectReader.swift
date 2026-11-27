/// Reads a compose file's secrets and configs.
struct ProjectReader {
    let variables: Variables
    let lines: [String]

    /// The text with variables substituted, or `nil` when it uses one the conversation does not set (compose would
    /// take it from an unseen shell) or one this reader does not follow.
    func resolve(_ text: String) -> String? {
        guard let result = try? Interpolation.resolve(text, variables), result.unknown.isEmpty else { return nil }
        return result.value
    }

    func line(_ number: Int) -> String {
        number > 0 && number <= lines.count ? lines[number - 1].trimmed : ""
    }

    func read(_ root: ComposeNode) -> SecretProject {
        var problems: [SecretFileFinding] = []
        var declarations: [SecretDeclaration] = []
        for kind in SecretKind.allCases {
            for entry in root[kind.section]?.entries ?? [] {
                let (declaration, problem) = self.declaration(entry, kind: kind)
                declarations.append(declaration)
                if let problem {
                    problems.append(SecretFileFinding(problem: problem, service: entry.key, line: entry.line,
                                                      detail: entry.key, source: line(entry.line)))
                }
            }
        }
        var services: [SecretService] = []
        for entry in root["services"]?.entries ?? [] {
            let (service, found) = self.service(entry, declared: declarations)
            services.append(service)
            problems += found
        }
        let ordered = problems.enumerated().sorted { ($0.element.line, $0.offset) < ($1.element.line, $1.offset) }
        return SecretProject(declarations: declarations, services: services, problems: ordered.map(\.element))
    }

    /// A declaration and the problem compose refuses it for, checked in the order compose does: the schema
    /// (`content:` under a secret) first, then the sources.
    func declaration(_ entry: ComposeEntry, kind: SecretKind) -> (SecretDeclaration, SecretFileProblem?) {
        let value = entry.value
        let external = value["external"]?.text.map { $0.lowercased() == "true" } ?? false
        var sources: [SecretSource] = []
        if let file = value["file"]?.text { sources.append(.file(file)) }
        if let name = value["environment"]?.text { sources.append(.environment(name)) }
        let content = value.entry("content") != nil
        if content { sources.append(.content) }
        let problem: SecretFileProblem? = if kind == .secret, content {
            .contentOnSecret
        } else if sources.count > 1 {
            .conflictingSources
        } else if sources.isEmpty, !external {
            .missingSource
        } else {
            nil
        }
        let source: SecretSource = external ? .external : problem == nil ? sources[0] : .none
        let declaration = SecretDeclaration(kind: kind, key: entry.key, source: source,
                                            name: value["name"]?.text.flatMap(resolve), line: entry.line)
        return (declaration, problem)
    }

    struct Item {
        let grant: SecretGrant
        var issues: [(problem: SecretFileProblem, detail: String)]
    }

    /// A service's grants, secrets first. Every listed key must be declared. On a path one kind uses twice the
    /// last grant wins; a secret and a config on one path keep the secret when both are files, the config when both
    /// are copied values, and stop `up` when one is a file and the other a copy ("device or resource busy").
    func service(_ entry: ComposeEntry, declared: [SecretDeclaration]) -> (SecretService, [SecretFileFinding]) {
        var items: [Item] = []
        for kind in SecretKind.allCases {
            guard let list = entry.value.entry(kind.section) else { continue }
            var searchFrom = list.line
            for node in list.value.items ?? [] {
                guard let (grant, next) = self.grant(node, kind: kind, after: searchFrom) else { continue }
                searchFrom = next
                items.append(Item(grant: grant, issues: issues(grant, declared: declared)))
            }
        }
        let kept = keep(&items, declared: declared)
        var problems = items.flatMap { item in
            item.issues.map {
                SecretFileFinding(problem: $0.problem, service: entry.key, line: item.grant.line, detail: $0.detail,
                                  source: line(item.grant.line))
            }
        }
        let paths = Set(kept.map(\.path))
        for variable in environment(entry.value) where variable.name.hasSuffix("_FILE")
            && variable.value.hasPrefix("/run/secrets/") && !paths.contains(variable.value) {
            problems.append(SecretFileFinding(problem: .fileVariableMismatch, service: entry.key, line: variable.line,
                                              detail: "\(variable.name)=\(variable.value)",
                                              source: line(variable.line)))
        }
        return (SecretService(name: entry.key, grants: kept), problems)
    }

    /// The grants the container sees, with the duplicate and conflict issues added to the items they drop.
    func keep(_ items: inout [Item], declared: [SecretDeclaration]) -> [SecretGrant] {
        var kept: [SecretGrant] = []
        for index in items.indices {
            let grant = items[index].grant
            guard let earlier = kept.firstIndex(where: { $0.path == grant.path }) else {
                kept.append(grant)
                continue
            }
            let copied = { (grant: SecretGrant) in
                declared.last { $0.kind == grant.kind && $0.key == grant.key }?.source.honoursOwnership
            }
            switch (kept[earlier].kind == grant.kind, copied(kept[earlier]), copied(grant)) {
            case (true, _, _), (false, true?, true?):
                kept[earlier] = grant
                items[index].issues.append((.duplicateTarget, grant.path))
            case (false, false?, false?):
                items[index].issues.append((.duplicateTarget, grant.path))
            case (false, .some, .some):
                items[index].issues.append((.mountConflict, grant.path))
            default:
                break
            }
        }
        return kept
    }

    /// One list item: `- key` or a mapping with `source:`; `nil` when it uses a variable nobody set.
    func grant(_ node: ComposeNode, kind: SecretKind, after searchFrom: Int) -> (SecretGrant, Int)? {
        let key: String?
        var target: String?
        var ownership: [String: String] = [:]
        let number: Int
        if let text = node.text {
            number = itemLine(text, after: searchFrom)
            key = resolve(text)
        } else {
            number = node.entries?.first?.line ?? searchFrom
            key = node["source"]?.text.flatMap(resolve)
            if let written = node["target"]?.text {
                guard let resolved = resolve(written) else { return nil }
                target = resolved
            }
            for field in ["uid", "gid", "mode"] {
                guard let written = node[field]?.text else { continue }
                guard let resolved = resolve(written) else { return nil }
                ownership[field] = resolved
            }
        }
        guard let key, !key.isEmpty else { return nil }
        let grant = SecretGrant(kind: kind, key: key, target: target, path: kind.path(key: key, target: target),
                                uid: ownership["uid"], gid: ownership["gid"], mode: ownership["mode"], line: number)
        return (grant, max(searchFrom, number))
    }

    func issues(_ grant: SecretGrant, declared: [SecretDeclaration])
        -> [(problem: SecretFileProblem, detail: String)] {
        guard let declaration = declared.last(where: { $0.kind == grant.kind && $0.key == grant.key }) else {
            return [(grant.kind == .secret ? .undefinedSecret : .undefinedConfig, grant.key)]
        }
        var issues: [(problem: SecretFileProblem, detail: String)] = []
        if declaration.source == .external { issues.append((.externalWithoutSwarm, grant.key)) }
        if grant.writesOwnership, case .file = declaration.source { issues.append((.modeOnFileSource, grant.key)) }
        if let mode = grant.mode, grant.decimalModeBits != nil, declaration.source.honoursOwnership == true {
            issues.append((.decimalMode, mode))
        }
        return issues
    }

    struct Variable {
        let name: String
        let value: String
        let line: Int
    }

    /// A service's `environment:` as name, value (variables substituted) and line; a value nobody can know is
    /// left out.
    func environment(_ service: ComposeNode) -> [Variable] {
        guard let section = service.entry("environment") else { return [] }
        if let entries = section.value.entries {
            return entries.compactMap { entry in
                entry.value.text.flatMap(resolve).map { Variable(name: entry.key, value: $0, line: entry.line) }
            }
        }
        var searchFrom = section.line
        return (section.value.items ?? []).compactMap { node in
            guard let text = node.text, let equals = text.firstIndex(of: "=") else { return nil }
            searchFrom = itemLine(text, after: searchFrom)
            let line = searchFrom
            return resolve(String(text[text.index(after: equals)...])).map {
                Variable(name: String(text[..<equals]), value: $0, line: line)
            }
        }
    }

    /// The line of a list item: the first line after `after` that holds it.
    func itemLine(_ text: String, after: Int) -> Int {
        for number in (after + 1)...max(after + 1, lines.count) where number <= lines.count
            && lines[number - 1].contains(text) {
            return number
        }
        return after
    }
}
