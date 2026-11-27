@testable import ComposeSecretClaimKit
import Testing

@Suite("Model")
struct ModelTests {
    @Test func paths() {
        #expect(SecretKind.secret.path(key: "db", target: nil) == "/run/secrets/db")
        #expect(SecretKind.secret.path(key: "db", target: "") == "/run/secrets/db")
        #expect(SecretKind.secret.path(key: "db", target: "./././pw") == "/run/secrets/pw")
        #expect(SecretKind.config.path(key: "c", target: "sub/x") == "/sub/x")
        #expect(SecretKind.config.path(key: "c", target: "/etc/c.conf") == "/etc/c.conf")
        #expect(SecretKind.allCases.map(\.section) == ["secrets", "configs"])
    }

    @Test func sources() {
        #expect(SecretSource.environment("X").honoursOwnership == true)
        #expect(SecretSource.content.honoursOwnership == true)
        #expect(SecretSource.file("./x").honoursOwnership == false)
        #expect(SecretSource.external.honoursOwnership == nil)
        #expect(SecretSource.none.honoursOwnership == nil)
    }

    func grant(mode: String?) -> SecretGrant {
        SecretGrant(kind: .secret, key: "k", target: nil, path: "/run/secrets/k", uid: nil, gid: nil, mode: mode,
                    line: 1)
    }

    @Test func modeBits() {
        #expect(grant(mode: "0400").modeBits == "400")
        #expect(grant(mode: "0o440").modeBits == "440")
        #expect(grant(mode: "400").modeBits == "620")
        #expect(grant(mode: "0").modeBits == "0")
        #expect(grant(mode: "rw").modeBits == nil)
        #expect(grant(mode: nil).modeBits == nil)
        #expect(!grant(mode: nil).writesOwnership)
    }

    @Test func rules() {
        for rule in SecretRule.allCases {
            #expect(rule.opposite.opposite == rule)
            #expect(rule.holds != rule.opposite.holds)
            let (canonical, affirmed) = rule.canonical(affirmed: true)
            #expect(!canonical.holds)
            #expect(affirmed == !rule.holds)
        }
    }

    @Test func problems() {
        let refused = SecretFileProblem.allCases.filter(\.isRefused)
        #expect(refused.count == 7)
        #expect(SecretFileProblem.allCases.filter(\.isWrong).count == 8)
        #expect(!SecretFileProblem.externalWithoutSwarm.isRefusedByConfig)
        let finding = SecretFileFinding(problem: .duplicateTarget, service: "app", line: 3, detail: "/x")
        #expect(finding.line == 3 && finding.source.isEmpty)
    }

    @Test func projectAccess() throws {
        let text = "services:\n  app:\n    image: a\n    secrets:\n      - s\nsecrets:\n  s:\n    file: ./s.txt\n"
        guard case let .project(project) = SecretProject.read(text, variables: Variables()) else {
            Issue.record("not read")
            return
        }
        #expect(project.service("app")?.grant(at: "/run/secrets/s")?.key == "s")
        #expect(project.service("db") == nil)
        #expect(project.paths(.secret, "s") == ["/run/secrets/s"])
        #expect(SecretProject.read("services:\n\tapp: x\n", variables: Variables())
            == .unfollowed("tabs in the indentation (line 2)"))
        #expect(SecretProject.read("name: x\n", variables: Variables()) == .none)
    }

    @Test func fileReading() {
        let text = """
        services:
          app:
            image: a
            environment:
              - TOKEN_FILE=/run/secrets/tokn
              - PLAIN=1
              - UNKNOWN_FILE=$NOBODY
              - JUSTANAME
            secrets: [zz]
            configs:
              - source: c
                target: $NOBODY
              - source: c
                mode: $NOBODY
              - source: ""
        """
        guard case let .project(project) = SecretProject.read(text, variables: Variables()) else {
            Issue.record("not read")
            return
        }
        #expect(project.problems.map(\.problem) == [.fileVariableMismatch, .undefinedSecret])
        #expect(project.problems.first?.detail == "TOKEN_FILE=/run/secrets/tokn")
        #expect(project.problems.first?.line == 5)
        #expect(project.problems.last?.line == 9)
        let empty = "services:\n  app:\n    image: a\n    environment:\n    secrets:\n"
        guard case let .project(bare) = SecretProject.read(empty, variables: Variables()) else {
            Issue.record("not read")
            return
        }
        #expect(bare.problems.isEmpty && bare.grants.isEmpty)
    }

    @Test func oddShapes() throws {
        let text = "services:\n  app:\n    image: a\n    secrets:\n      - {}\nsecrets:\nconfigs:\n"
        guard case let .project(project) = SecretProject.read(text, variables: Variables()) else {
            Issue.record("not read")
            return
        }
        #expect(project.declarations.isEmpty && project.grants.isEmpty)
        let noServices = "services:\nsecrets:\n  s:\n    file: ./s.txt\n"
        guard case let .project(declared) = SecretProject.read(noServices, variables: Variables()) else {
            Issue.record("not read")
            return
        }
        #expect(declared.declarations.map(\.key) == ["s"] && declared.services.isEmpty)
        #expect(try Interpolation.resolve("${GONE}", Variables(unset: ["GONE"])).value.isEmpty)
    }
}
