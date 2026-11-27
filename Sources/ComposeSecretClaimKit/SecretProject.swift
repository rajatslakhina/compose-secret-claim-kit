/// A top-level `secrets:` or `configs:` entry.
public struct SecretDeclaration: Sendable, Hashable {
    public let kind: SecretKind
    public let key: String
    public let source: SecretSource
    /// `name:`, variables substituted; `nil` when unset or unknown. It names the object, not the path.
    public let name: String?
    public let line: Int
}

/// One secret or config a service lists, and where it lands in the container.
public struct SecretGrant: Sendable, Hashable {
    public let kind: SecretKind
    /// The declaration it uses (`source:`, or the short form's text).
    public let key: String
    /// `target:` as written (variables substituted), or `nil`.
    public let target: String?
    /// The container path: see `SecretKind.path(key:target:)`.
    public let path: String
    /// `uid`, `gid` and `mode` as written (variables substituted).
    public let uid: String?
    public let gid: String?
    public let mode: String?
    public let line: Int

    /// The grant writes `uid`, `gid` or `mode`.
    public var writesOwnership: Bool {
        uid != nil || gid != nil || mode != nil
    }

    /// `mode` as the permission bits it sets, in octal: YAML reads `0400` and `0o400` as octal and `400` as
    /// decimal (which is `0620`); `nil` when unset or not a number.
    public var modeBits: String? {
        guard let mode else { return nil }
        if mode.hasPrefix("0o") { return Int(mode.dropFirst(2), radix: 8).map { String($0, radix: 8) } }
        if mode.hasPrefix("0"), mode.count > 1 { return Int(mode.dropFirst(), radix: 8).map { String($0, radix: 8) } }
        return Int(mode).map { String($0, radix: 8) }
    }

    /// For a `mode` written in decimal (`400`, which is `0620`), the octal bits it sets; `nil` otherwise.
    public var decimalModeBits: String? {
        guard let mode, !mode.hasPrefix("0"), let bits = modeBits, bits != mode else { return nil }
        return bits
    }
}

/// A service and the secrets and configs compose gives its containers.
public struct SecretService: Sendable, Hashable {
    public let name: String
    /// In file order, after compose drops an earlier grant on a repeated path.
    public let grants: [SecretGrant]

    public func grant(at path: String) -> SecretGrant? {
        grants.first { $0.path == path }
    }
}

/// What a compose file says about secrets and configs: the declarations, each service's grants, and the lines
/// compose refuses or that do not do what they look like.
public struct SecretProject: Sendable, Hashable {
    public let declarations: [SecretDeclaration]
    public let services: [SecretService]
    /// Every problem in the file, in file order.
    public let problems: [SecretFileFinding]

    public func declaration(_ kind: SecretKind, _ key: String) -> SecretDeclaration? {
        declarations.last { $0.kind == kind && $0.key == key }
    }

    public func service(_ name: String) -> SecretService? {
        services.first { $0.name == name }
    }

    /// Every grant of every service.
    public var grants: [SecretGrant] {
        services.flatMap(\.grants)
    }

    /// The paths a declaration lands on, over all services that list it.
    public func paths(_ kind: SecretKind, _ key: String) -> [String] {
        grants.filter { $0.kind == kind && $0.key == key }.map(\.path)
    }

    enum Reading: Hashable {
        case project(SecretProject)
        /// YAML this reader does not follow.
        case unfollowed(String)
        /// Not a compose file.
        case none
    }

    static func read(_ text: String, variables: Variables) -> Reading {
        let root: ComposeNode
        do {
            root = try ComposeYAML.parse(text)
        } catch {
            return .unfollowed(error.reason)
        }
        guard root["services"] != nil || root["secrets"] != nil || root["configs"] != nil else { return .none }
        return .project(ProjectReader(variables: variables, lines: text.components(separatedBy: "\n")).read(root))
    }

    /// Whether a code block is a compose file.
    static func looksLikeCompose(_ text: String) -> Bool {
        text.components(separatedBy: "\n").contains { line in
            ["services:", "secrets:", "configs:"].contains { line.hasPrefix($0) }
        }
    }
}
