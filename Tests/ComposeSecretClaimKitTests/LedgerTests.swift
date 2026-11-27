@testable import ComposeSecretClaimKit
import Testing

@Suite("Checker and ledger")
struct LedgerTests {
    let wrongAnswer = "Compose exposes the secret as an environment variable named `DB_PASSWORD`."

    @Test func ledgerMarksRepeats() async {
        let ledger = SecretLedger()
        let first = await ledger.review("Here it is.\n\n" + Probes.dbFile)
        #expect(first.verdict == .noClaims)
        let second = await ledger.review("Inside the container the password is at `/run/secrets/db_password`.")
        #expect(second.verdict == .verified)
        let third = await ledger.review(wrongAnswer)
        #expect(third.verdict == .wrong && third.repeatedCount == 0)
        let fourth = await ledger.review(wrongAnswer)
        #expect(fourth.repeatedCount == 1)
        let statistics = await ledger.statistics
        #expect(statistics == SecretLedger.Statistics(reviews: 4, claims: 3, flagged: 2, repeated: 1))
        await ledger.forget()
        let fresh = await ledger.review("Inside the container the password is at `/run/secrets/db_password`.")
        #expect(fresh.verdict == .noClaims)
    }

    @Test func reportsAndCorrections() {
        let checker = SecretClaimChecker()
        let report = checker.check(wrongAnswer, context: Probes.plainQuestion)
        #expect(report.summary == "wrong: 1 claim(s), 1 wrong, 0 caution")
        #expect(report.corrections.count == 1)
        let caution = checker.check(Probes.file("""
        services:
          api:
            image: a
            secrets:
              - source: k
                mode: 0400
        secrets:
          k:
            file: ./k.txt
        """), context: Probes.plainQuestion)
        #expect(caution.verdict == .caution)
        #expect(checker.claims(in: wrongAnswer, context: Probes.plainQuestion).count == 1)
        let claim = SecretClaim(kind: .rule(.secretIsFile, affirmed: true), sentence: "x")
        #expect(checker.judge(claim).severity == .holds)
        #expect(checker.scene(for: "nothing about containers here", context: "a recipe").aboutDocker == true)
        #expect(checker.scene(for: "a cake recipe").aboutDocker == false)
    }

    @Test func swarmConversationsKeepExternal() {
        let answer = Probes.file("""
        services:
          api:
            image: a
            secrets:
              - k
        secrets:
          k:
            external: true
        """) + "\nDeploy it with `docker stack deploy -c compose.yaml app`."
        #expect(SecretClaimChecker().check(answer).flagged.isEmpty)
        let quoted = SecretClaimChecker().check("It fails because of this line.\n\n" + Probes.externalFile,
                                                context: Probes.externalFile)
        #expect(quoted.flagged.isEmpty)
    }

    @Test func variablesFromEnvAndShell() {
        let file = """
        ```yaml
        services:
          app:
            image: a
            secrets:
              - source: s
                target: $TARGET
            configs:
              - source: c
                target: $CTARGET
        secrets:
          s:
            file: ./s.txt
        configs:
          c:
            content: x
        ```
        """
        let env = "In `.env`:\n\n```\nTARGET=pw\n```\n\n```sh\nexport CTARGET=/etc/c\n```\n"
        let scene = SecretClaimChecker().scene(for: "Here.", context: file + "\n" + env)
        #expect(scene.project?.paths(.secret, "s") == ["/run/secrets/pw"])
        #expect(scene.project?.paths(.config, "c") == ["/etc/c"])
        let dotenv = SecretClaimChecker().scene(for: "Here.", context: file + "\n```dotenv\nTARGET=a\n```\n")
        #expect(dotenv.project?.paths(.secret, "s") == ["/run/secrets/a"])
        let foreign = SecretClaimChecker().scene(for: "```yaml\napiVersion: v1\nkind: Secret\n```\n")
        #expect(foreign.project == nil)
        let unread = SecretClaimChecker().scene(for: "```yaml\nservices:\n  a: &x\n```\n")
        #expect(unread.project == nil && unread.aboutDocker)
    }
}
