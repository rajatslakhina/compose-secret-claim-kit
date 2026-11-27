/// Something in a compose file's secrets or configs that compose refuses, or that does not do what it looks like.
public enum SecretFileProblem: String, Sendable, Hashable, CaseIterable {
    /// A service lists a secret the top-level `secrets:` key does not declare: compose refuses the file ("refers to
    /// undefined secret").
    case undefinedSecret
    /// A service lists a config the top-level `configs:` key does not declare: compose refuses the file.
    case undefinedConfig
    /// A declaration with no `file:` or `environment:` (a config may also use `content:`), and not `external`:
    /// compose refuses the file ("one of file|environment must be set").
    case missingSource
    /// A declaration with more than one source: compose refuses the file ("attributes are mutually exclusive").
    case conflictingSources
    /// `content:` under a secret: only configs take it; compose refuses the file ("Additional property content is
    /// not allowed").
    case contentOnSecret
    /// An `external` secret or config that a service lists: `docker compose config` accepts the file, but
    /// `docker compose up` stops with "unsupported external secret" (it works only with `docker stack deploy`).
    case externalWithoutSwarm
    /// Two grants of one service on the same container path: compose keeps one and drops the other silently (the last
    /// of one kind; of a secret and a config, the secret when both are files, the config when both are copied).
    case duplicateTarget
    /// A secret and a config of one service on the same path, one a `file:` (bind-mounted) and the other copied
    /// (`environment:` or `content:`): `docker compose up` stops with "device or resource busy".
    case mountConflict
    /// `uid`, `gid` or `mode` on a grant whose declaration is a `file:`: compose bind-mounts the host file and ignores
    /// them, so the file keeps the host's owner and mode.
    case modeOnFileSource
    /// `mode:` written in decimal (`400`) on a copied value: YAML reads it as the number 400, which is `0620`.
    case decimalMode
    /// An `environment:` value `*_FILE=/run/secrets/...` naming a path no secret of that service is mounted on: the
    /// image looks for a file that is not there.
    case fileVariableMismatch

    /// `docker compose config` refuses the file.
    public var isRefusedByConfig: Bool {
        [.undefinedSecret, .undefinedConfig, .missingSource, .conflictingSources, .contentOnSecret].contains(self)
    }

    /// Compose stops on this file before any container runs (`config`, or `up`).
    public var isRefused: Bool {
        isRefusedByConfig || self == .externalWithoutSwarm || self == .mountConflict
    }

    /// Wrong as written, not only worth a second look.
    public var isWrong: Bool {
        isRefused || self == .duplicateTarget
    }
}

/// One file problem and where it is.
public struct SecretFileFinding: Sendable, Hashable {
    public let problem: SecretFileProblem
    /// The service, or the top-level key for a declaration problem.
    public let service: String
    /// The line of the file the problem is on.
    public let line: Int
    /// The text the problem is about: the key, the container path, the variable.
    public let detail: String
    /// The source line, for telling a line the question showed from one the answer wrote.
    let source: String

    public init(problem: SecretFileProblem, service: String, line: Int, detail: String) {
        self.init(problem: problem, service: service, line: line, detail: detail, source: "")
    }

    init(problem: SecretFileProblem, service: String, line: Int, detail: String, source: String) {
        self.problem = problem
        self.service = service
        self.line = line
        self.detail = detail
        self.source = source
    }
}
