/// The two kinds of file compose can hand a container from a top-level declaration.
public enum SecretKind: String, Sendable, Hashable, CaseIterable {
    /// A top-level `secrets:` entry; a service lists it under its own `secrets:`.
    case secret
    /// A top-level `configs:` entry; a service lists it under its own `configs:`.
    case config

    /// The compose key both levels use.
    public var section: String {
        self == .secret ? "secrets" : "configs"
    }

    /// Where a grant without an absolute `target` lands: `/run/secrets/<target or key>` for a secret,
    /// `/<target or key>` for a config (probed on Docker Compose 2.32.4).
    public var directory: String {
        self == .secret ? "/run/secrets/" : "/"
    }

    /// The path a grant of `key` lands on: an absolute `target` as written, a relative one under `directory` (a
    /// leading `./` dropped), none at `directory + key`. The declaration's `name:` plays no part.
    public func path(key: String, target: String?) -> String {
        guard var target, !target.isEmpty else { return directory + key }
        if target.hasPrefix("/") { return target }
        while target.hasPrefix("./") { target.removeFirst(2) }
        return directory + target
    }
}

/// Where a declaration's content comes from.
public enum SecretSource: Sendable, Hashable {
    /// `file:`, as written: compose bind-mounts the host file read-only.
    case file(String)
    /// `environment:`, the variable's name: compose copies its value into the container.
    case environment(String)
    /// `content:` (configs only): compose copies the text into the container.
    case content
    /// `external: true`: the Swarm object of that name; plain `docker compose up` refuses it.
    case external
    /// No usable source: compose refuses the file.
    case none

    /// Whether a grant's `uid`, `gid` and `mode` take effect. Compose prints "not supported, they will be ignored"
    /// either way, but only a file source ignores them: a copied value gets the owner and mode the grant asks for.
    public var honoursOwnership: Bool? {
        switch self {
        case .environment, .content: true
        case .file: false
        case .external, .none: nil
        }
    }
}
