@testable import ComposeSecretClaimKit
import Testing

@Suite("Parity with docker compose")
struct ParityTests {
    /// `parity.py` runs compose under `env -i`, so these are unset there.
    let variables = Variables(unset: ["T", "F"])

    /// The mode, uid and gid a grant's file has in the container: what the grant asks for when the value is copied
    /// (defaults 444, 0, 0), the host file's (644, 501, 20 through colima) when it is bind-mounted.
    static func ownership(_ grant: SecretGrant, _ project: SecretProject) -> String {
        guard project.declaration(grant.kind, grant.key)?.source.honoursOwnership == true else { return "644 501 20" }
        return "\(grant.modeBits ?? "444") \(grant.uid ?? "0") \(grant.gid ?? "0")"
    }

    @Test func everyCaseMatches() throws {
        #expect(ParityFixture.rows.count == 132)
        for row in ParityFixture.rows {
            guard case let .project(project) = SecretProject.read(row.yaml, variables: variables) else {
                Issue.record("not read: \(row.yaml)")
                continue
            }
            let byConfig = project.problems.contains { $0.problem.isRefusedByConfig }
            let refused = project.problems.contains { $0.problem.isRefused }
            #expect(byConfig == row.configRefused, "\(row.yaml)")
            #expect(refused == row.upRefused, "\(row.yaml)")
            guard !row.upRefused else { continue }
            let kit = project.services.flatMap { service in
                service.grants.map { "\(service.name) \($0.path) \($0.key) \(Self.ownership($0, project))" }
            }.sorted()
            let compose = row.files.map { "\($0.0) \($0.1) \($0.2) \($0.3) \($0.4) \($0.5)" }.sorted()
            #expect(kit == compose, "\(row.yaml)")
        }
    }
}
