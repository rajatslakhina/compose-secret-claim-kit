/// A general statement about how plain `docker compose` (not Swarm) treats secrets and configs, settled against
/// Docker Compose 2.32.4 and Docker Engine 27.4.
public enum SecretRule: String, Sendable, Hashable, CaseIterable {
    /// A secret reaches the container as an environment variable. Wrong: it is a file (`/run/secrets/<name>`).
    case secretAsEnvironmentVariable
    /// A secret reaches the container as a file. Holds.
    case secretIsFile
    /// Compose secrets need Swarm. Wrong: `file:` and `environment:` secrets work with plain `docker compose up`.
    case secretsNeedSwarm
    /// Plain compose handles secrets without Swarm. Holds.
    case secretsWorkWithoutSwarm
    /// `docker compose up` uses an `external` secret made with `docker secret create`. Wrong: it stops with
    /// "unsupported external secret"; only `docker stack deploy` reads Swarm secrets.
    case externalWorksWithCompose
    /// An `external` secret needs Swarm (`docker stack deploy`). Holds.
    case externalNeedsSwarm
    /// Compose encrypts secrets. Wrong outside Swarm: the container reads the host file, or a copied value, as it is.
    case secretEncrypted
    /// Outside Swarm a secret is plain text. Holds.
    case secretPlainText
    /// Compose mounts secrets on a tmpfs, in memory. Wrong outside Swarm: a `file:` secret is a read-only bind mount
    /// of the host file and a copied value is a file in the container's own filesystem.
    case secretOnTmpfs
    /// Outside Swarm a secret is the host file or a copied file, on disk. Holds.
    case secretOnDisk
    /// A top-level declaration makes a secret available to every service. Wrong: only services that list it get it.
    case declarationGrantsAll
    /// A service gets a secret only by listing it. Holds.
    case serviceMustList
    /// Compose creates (or mounts) an empty secret when its `file:` is missing. Wrong: `up` fails ("bind source path
    /// does not exist").
    case missingFileCreated
    /// A missing secret file stops `up`. Holds.
    case missingFileFails
    /// A secret takes `content:`. Wrong: only configs do; compose refuses it under a secret.
    case contentForSecrets
    /// `content:` is for configs only. Holds.
    case contentOnlyForConfigs

    public var holds: Bool {
        switch self {
        case .secretIsFile, .secretsWorkWithoutSwarm, .externalNeedsSwarm, .secretPlainText, .secretOnDisk,
             .serviceMustList,
             .missingFileFails, .contentOnlyForConfigs:
            true
        default:
            false
        }
    }

    /// The rule that says the opposite.
    var opposite: SecretRule {
        switch self {
        case .secretAsEnvironmentVariable: .secretIsFile
        case .secretIsFile: .secretAsEnvironmentVariable
        case .secretsNeedSwarm: .secretsWorkWithoutSwarm
        case .secretsWorkWithoutSwarm: .secretsNeedSwarm
        case .externalWorksWithCompose: .externalNeedsSwarm
        case .externalNeedsSwarm: .externalWorksWithCompose
        case .secretEncrypted: .secretPlainText
        case .secretPlainText: .secretEncrypted
        case .secretOnTmpfs: .secretOnDisk
        case .secretOnDisk: .secretOnTmpfs
        case .declarationGrantsAll: .serviceMustList
        case .serviceMustList: .declarationGrantsAll
        case .missingFileCreated: .missingFileFails
        case .missingFileFails: .missingFileCreated
        case .contentForSecrets: .contentOnlyForConfigs
        case .contentOnlyForConfigs: .contentForSecrets
        }
    }

    /// The rule and whether it is stated true, written with the first rule of its pair.
    func canonical(affirmed: Bool) -> (SecretRule, Bool) {
        holds ? (opposite, !affirmed) : (self, affirmed)
    }
}
