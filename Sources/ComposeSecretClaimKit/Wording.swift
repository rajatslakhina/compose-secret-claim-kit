/// The corrections people read.
enum Wording {
    static func correction(_ kind: SecretClaim.Kind) -> String {
        switch kind {
        case let .rule(rule, _): self.rule(rule)
        case let .path(kind, key, stated, actual): path(kind: kind, key: key, stated: stated, actual: actual)
        case let .place(kind, stated): place(kind: kind, stated: stated)
        case let .ownership(key, _, honoured, misread): ownership(key: key, honoured: honoured, misread: misread)
        case let .file(finding): file(finding)
        }
    }

    static func rule(_ rule: SecretRule) -> String {
        switch rule.canonical(affirmed: true).0 {
        case .secretAsEnvironmentVariable:
            "A compose secret reaches the container as a file (`/run/secrets/<name>`), not as an environment variable; "
                + "an image that wants a variable usually reads `<NAME>_FILE` instead."
        case .secretsNeedSwarm:
            "Plain `docker compose up` handles `file:` and `environment:` secrets without Swarm; only `external: true` "
                + "needs Swarm (`docker stack deploy`)."
        case .externalWorksWithCompose:
            "`docker compose up` refuses an `external` secret (\"unsupported external secret\"): Swarm secrets "
                + "made with `docker secret create` work only with `docker stack deploy`. Use `file:` or "
                + "`environment:` instead."
        case .secretEncrypted:
            "Outside Swarm, compose does not encrypt secrets: the container reads the host file (bind-mounted "
                + "read-only) or a copied value, in plain text."
        case .secretOnTmpfs:
            "Outside Swarm, compose mounts no tmpfs for secrets: a `file:` secret is a read-only bind mount of the "
                + "host file, and an `environment:` value is copied into the container's own filesystem."
        case .declarationGrantsAll:
            "A top-level declaration only says where a secret comes from: a service gets it only by listing it under "
                + "its own `secrets:` (or `configs:`)."
        case .missingFileCreated:
            "Compose does not create a missing secret file: `docker compose up` fails (\"bind source path does not "
                + "exist\")."
        default:
            "Only configs take `content:`; under a secret compose refuses the file (\"Additional property content is "
                + "not allowed\"). Use `file:` or `environment:`."
        }
    }

    static func path(kind: SecretKind, key: String, stated: String, actual: [String]) -> String {
        let paths = actual.map { "`\($0)`" }.joined(separator: " and ")
        let rule = kind == .secret
            ? "a secret lands in `/run/secrets/<target or key>` unless `target` is absolute"
            : "a config lands at `/<target or key>` unless `target` is absolute"
        return "Compose mounts `\(key)` at \(paths), not `\(stated)`: \(rule), and `name:` does not change the path."
    }

    static func place(kind: SecretKind, stated: String) -> String {
        if kind == .secret {
            return "Compose mounts a secret at `/run/secrets/<target or key>` (or an absolute `target`), not under "
                + "`\(stated)`."
        }
        return "Compose mounts a config at `/<target or key>`, the container's root (or an absolute `target`), not "
            + "under `\(stated)`."
    }

    static func ownership(key: String, honoured: Bool, misread: String?) -> String {
        if let misread {
            return "`\(key)`'s `mode` is written in decimal, so it sets `0\(misread)`, not the octal mode it looks "
                + "like: write it with a leading `0` (`0400`)."
        }
        if honoured {
            return "`\(key)` comes from `environment:` or `content:`, so compose copies it and does apply its `uid`, "
                + "`gid` and `mode` (in spite of the \"not supported\" warning it prints)."
        }
        return "`\(key)` comes from a `file:`, so compose bind-mounts the host file and ignores `uid`, `gid` and "
            + "`mode`: the file keeps the host's owner and mode."
    }

    static func file(_ finding: SecretFileFinding) -> String {
        "`\(finding.service)`, line \(finding.line): " + problem(finding)
    }

    static func problem(_ finding: SecretFileFinding) -> String {
        let detail = finding.detail
        switch finding.problem {
        case .undefinedSecret:
            return "`\(detail)` is not declared under the top-level `secrets:` key, so compose refuses the file."
        case .undefinedConfig:
            return "`\(detail)` is not declared under the top-level `configs:` key, so compose refuses the file."
        case .missingSource:
            return "`\(detail)` has no source; a secret needs `file:` or `environment:` (a config may use "
                + "`content:`), so compose refuses the file."
        case .conflictingSources:
            return "`\(detail)` has more than one source (`file:`, `environment:`, `content:`); compose refuses the "
                + "file."
        case .contentOnSecret:
            return "a secret cannot take `content:` (only configs do); compose refuses the file. Use `file:` or "
                + "`environment:`."
        default:
            return mountProblem(finding)
        }
    }

    static func mountProblem(_ finding: SecretFileFinding) -> String {
        let detail = finding.detail
        switch finding.problem {
        case .externalWithoutSwarm:
            return "`\(detail)` is `external`; `docker compose up` stops with \"unsupported external secret\" (it "
                + "works only with `docker stack deploy`)."
        case .duplicateTarget:
            return "a second grant on `\(detail)`; compose keeps only one of them and drops the other."
        case .mountConflict:
            return "a secret and a config on `\(detail)`, one a file and one a copied value; `docker compose up` stops "
                + "with \"device or resource busy\"."
        case .decimalMode:
            return "`mode: \(detail)` is a decimal number, so the file gets a different mode than it looks like; "
                + "write it with a leading `0` (`0\(detail)`)."
        case .modeOnFileSource:
            return "`\(detail)` comes from a `file:`, so compose ignores `uid`, `gid` and `mode` here; the file keeps "
                + "the host's owner and mode."
        default:
            return "`\(detail)`: no secret of this service is mounted there, so the image looks for a file that does "
                + "not exist."
        }
    }
}
