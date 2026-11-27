@testable import ComposeSecretClaimKit
import Testing

@Suite("Wording")
struct WordingTests {
    @Test func everyCorrectionReads() {
        for rule in SecretRule.allCases {
            #expect(!Wording.rule(rule).isEmpty)
        }
        #expect(Wording.rule(.contentOnlyForConfigs).contains("Only configs take"))
        for problem in SecretFileProblem.allCases {
            let finding = SecretFileFinding(problem: problem, service: "app", line: 2, detail: "x")
            #expect(Wording.file(finding).hasPrefix("`app`, line 2: "))
        }
        let path = SecretClaim.Kind.path(kind: .config, key: "c", stated: "/run/configs/c", actual: ["/c", "/d"])
        #expect(Wording.correction(path).contains("`/c` and `/d`"))
        #expect(Wording.correction(.place(kind: .secret, stated: "/var/secrets/<name>")).contains("/run/secrets"))
        #expect(Wording.correction(.place(kind: .config, stated: "/run/configs/")).contains("root"))
        #expect(Wording.correction(.ownership(key: "k", statedApplies: false, honoured: true, misread: nil)).contains("does apply"))
        #expect(Wording.correction(.ownership(key: "k", statedApplies: true, honoured: false, misread: nil)).contains("ignores"))
        #expect(Wording.correction(.rule(.secretEncrypted, affirmed: true)).contains("encrypt"))
        let file = SecretFileFinding(problem: .mountConflict, service: "a", line: 1, detail: "/x")
        #expect(Wording.correction(.file(file)).contains("device or resource busy"))
    }
}
