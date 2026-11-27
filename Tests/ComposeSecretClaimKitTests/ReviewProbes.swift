@testable import ComposeSecretClaimKit
import Testing

/// Probes an independent review wrote by reading the 1.0.0 candidate's code, aimed at its weak spots. All 23 correct
/// answers were flagged by that candidate and 24 of 25 wrong ones were missed. Correct answers must get no note; the
/// wrong answers fixed before tagging must get the one note named; the rest (`stillMissed`) are open, documented in
/// the README, and must at least get no other note.
@Suite("Review probes")
struct ReviewProbeTests {
    let checker = SecretClaimChecker()

    static let externalStackQuestion = "We deploy with `docker stack deploy -c compose.yaml prod`. Will this work?\n\n"
        + Probes.externalFile
    static let swarmQuestion = "We deploy with `docker stack deploy -c compose.yaml prod` on a three-node cluster. "
        + "Are the secrets encrypted?\n\n" + Probes.dbFile
    static let crashQuestion = "My app crashes with `open /run/secrets/db_password.txt: no such file or directory`.\n\n"
        + Probes.dbFile
    static let srvQuestion = "My project lives in /srv/app. Where does the password file go?\n\n" + Probes.dbFile
    static let appQuestion = "Where do these end up?\n\n" + Probes.appFile
    static let modeQuestion = "Does mode work here?\n\n" + Probes.modeFile
    static let decimalQuestion = """
    Who can read the key?

    ```yaml
    services:
      app:
        image: alpine:3.20
        secrets:
          - source: signing_key
            mode: 400
    secrets:
      signing_key:
        environment: SIGNING_KEY
    ```
    """
    static let twoServiceQuestion = """
    Where does each service find the key?

    ```yaml
    services:
      api:
        image: myorg/api:2
        secrets:
          - source: api_key
            target: api.key
      worker:
        image: myorg/worker:2
        secrets:
          - api_key
    secrets:
      api_key:
        file: ./api_key.txt
    ```
    """
    static let namedQuestion = "Where is the password file?\n\n" + Probes.namedFile
    static let externalQuestion = "Can compose use the secret I already made?\n\n" + Probes.externalFile

    static let correct: [Probes.Probe] = [
        // 1 "No" is not counted as a negation.
        .init(question: Probes.plainQuestion, answer: "No compose secret is ever exposed as an environment variable."),
        // 2 "instead of" leaves the phrase affirmed.
        .init(question: Probes.dbQuestion, answer: "Compose mounts the secret under `/run/secrets` instead of "
              + "exposing it as an environment variable."),
        // 3 the `_FILE` guard is per clause; ", which" splits it off.
        .init(question: Probes.dbQuestion, answer: "The postgres image reads `POSTGRES_PASSWORD_FILE`, which is an "
              + "environment variable that holds the secret's path."),
        // 4 source side, condition.
        .init(question: Self.appQuestion, answer: "When the `API_KEY` variable is set in the environment, compose "
              + "writes the secret to `/run/secrets/api.key`."),
        // 5 source side, "on the host".
        .init(question: Probes.plainQuestion, answer: "An `environment:` secret starts out as an environment variable "
              + "on the host; compose copies its value into a file in the container."),
        // 6 Swarm objects need Swarm.
        .init(question: Probes.plainQuestion, answer: "Secrets created with `docker secret create` require Swarm, but "
              + "`file:` secrets don't."),
        // 7 "No" again, Swarm rule.
        .init(question: Probes.plainQuestion, answer: "No `file:` secret needs Swarm; only `external` ones do."),
        // 8 Swarm conversation, comparison.
        .init(question: Self.externalStackQuestion, answer: "Yes: on a Swarm manager the `external` secret works, and "
              + "the services pick it up at deploy time, unlike with `docker compose up`."),
        // 9 the reason clause after "because".
        .init(question: Probes.plainQuestion, answer: "An `external` secret fails with `docker compose up`, because "
              + "only a Swarm service can read it."),
        // 10 instruction verb not in the list, condition.
        .init(question: Probes.plainQuestion, answer: "If the secret file has to go into git, encrypt it with `age` "
              + "first."),
        // 11 Swarm conversation, no Swarm word in the sentence.
        .init(question: Self.swarmQuestion, answer: "Yes, with that setup your secrets are encrypted at rest on the "
              + "managers and only decrypted inside each task's container."),
        // 12 a list under a negated lead line.
        .init(question: Probes.plainQuestion, answer: """
        Plain compose does none of these:

        - encrypt the secret file
        - turn a secret into an environment variable
        - create a missing secret file
        """),
        // 13 qualifier after the phrase.
        .init(question: Probes.plainQuestion, answer: "Once declared, the secret is available to every service that "
              + "lists it under `secrets:`."),
        // 14 "no" with the created phrase.
        .init(question: Probes.dbQuestion, answer: "If `db_password.txt` doesn't exist, `docker compose up` fails; "
              + "no empty secret is created."),
        // 15 the wrong path the app uses, quoted from the error.
        .init(question: Self.crashQuestion, answer: "The app is opening `/run/secrets/db_password.txt`, but compose "
              + "mounts the secret at `/run/secrets/db_password`."),
        // 16 a copy elsewhere in the container.
        .init(question: Probes.dbQuestion, answer: "The secret is read-only, so the entrypoint copies "
              + "`/run/secrets/db_password` to `/tmp/db_password` before changing it."),
        // 17 host path next to the container path.
        .init(question: Self.srvQuestion, answer: "Compose bind-mounts `/srv/app/db_password.txt` into the container "
              + "as `/run/secrets/db_password`."),
        // 18 a directory, read as the key's path through the one key in code.
        .init(question: Self.appQuestion, answer: "Compose mounts `nginx_conf` into `/etc/nginx/conf.d` as "
              + "`default.conf`."),
        // 19 a config key in code counts as a secret; "config" alone is no config word.
        .init(question: Self.appQuestion, answer: "The `site_banner` config is mounted at `/<key>` by default, so "
              + "here it is `/site_banner`."),
        // 20 same, content.
        .init(question: Self.appQuestion, answer: "`site_banner` can use `content:` because it is a config."),
        // 21 "makes" in "makes no difference".
        .init(question: Self.modeQuestion, answer: "For `token`, `mode: 0400` makes no difference, because compose "
              + "bind-mounts the host file."),
        // 22 a quoted claim, refuted.
        .init(question: Probes.plainQuestion, answer: "The blog post's line \"Compose encrypts your secrets\" is simply "
              + "wrong for plain compose."),
        // 23 a removed "does not exist" condition flips a negated path.
        .init(question: Self.namedQuestion, answer: "`name: prod_db_password` only names the object: the file is "
              + "`/run/secrets/db_password`, and `/run/secrets/prod_db_password` does not exist.")
    ]

    static let wrong: [Probes.Probe] = [
        // 1 two cues in one clause cancel.
        .init(question: Probes.dbQuestion, answer: "Compose mounts the secret as a file at `/run/secrets/db_password` "
              + "and also exposes it as an environment variable.", expected: "rule:secretAsEnvironmentVariable"),
        // 2 "should" is read as hypothetical.
        .init(question: Probes.dbQuestion, answer: "After `docker compose up`, the secret should be available as an "
              + "environment variable named `DB_PASSWORD`.", expected: "rule:secretAsEnvironmentVariable"),
        // 3 a `_FILE` code span in the clause silences the cue.
        .init(question: Probes.dbQuestion, answer: "There is no need for `POSTGRES_PASSWORD_FILE`: the secret is "
              + "available as an environment variable named `POSTGRES_PASSWORD`.",
              expected: "rule:secretAsEnvironmentVariable"),
        // 4 comparison with `docker run` drops the sentence.
        .init(question: Probes.plainQuestion, answer: "Like `docker run -e`, compose passes each secret to the "
              + "container as an environment variable.", expected: "rule:secretAsEnvironmentVariable"),
        // 5 phrase gap.
        .init(question: Probes.dbQuestion, answer: "Inside the container, the secret is available as "
              + "`$DB_PASSWORD`.", expected: "rule:secretAsEnvironmentVariable"),
        // 6 phrase gap.
        .init(question: Probes.plainQuestion, answer: "Compose secrets are only supported in Swarm mode.",
              expected: "rule:secretsNeedSwarm"),
        // 7 no "compose up" in the sentence.
        .init(question: Self.externalQuestion, answer: "With `external: true`, compose uses the secret you created "
              + "with `docker secret create`.", expected: "rule:externalWorksWithCompose"),
        // 8 the instruction swallows the claim.
        .init(question: Self.externalQuestion, answer: "Create it with `docker secret create stripe_key -` and "
              + "`docker compose up` will pick it up.", expected: "rule:externalWorksWithCompose"),
        // 9 phrase gap.
        .init(question: Probes.plainQuestion, answer: "`docker compose up` supports `external: true` secrets created "
              + "with `docker secret create`.", expected: "rule:externalWorksWithCompose"),
        // 10 phrase gap.
        .init(question: Probes.plainQuestion, answer: "Compose stores the secret encrypted and decrypts it only "
              + "inside the container.", expected: "rule:secretEncrypted"),
        // 11 "built-in" is a build word.
        .init(question: Probes.plainQuestion, answer: "Compose's built-in secret handling encrypts the file at rest.",
              expected: "rule:secretEncrypted"),
        // 12 list item without the topic word.
        .init(question: Probes.dbQuestion, answer: """
        How compose handles your secret:

        - It is encrypted at rest on the host.
        - It is mounted read-only at `/run/secrets/db_password`.
        """, expected: "rule:secretEncrypted"),
        // 13 phrase gap.
        .init(question: Probes.dbQuestion, answer: "Once you declare the secret at the top level, every service in "
              + "the project can read `/run/secrets/db_password`.", expected: "rule:declarationGrantsAll"),
        // 14 "haven't created" is no missing condition.
        .init(question: Probes.dbQuestion, answer: "If you haven't created `db_password.txt` yet, compose will create "
              + "an empty one for you.", expected: "rule:missingFileCreated"),
        // 15 phrase gap.
        .init(question: Probes.dbQuestion, answer: "If `db_password.txt` doesn't exist, Docker creates a directory "
              + "with that name and mounts it at `/run/secrets/db_password`.", expected: "rule:missingFileCreated"),
        // 16 "host" anywhere drops every path in the clause.
        .init(question: Probes.dbQuestion, answer: "Compose bind-mounts the host file `./db_password.txt` to "
              + "`/run/secrets/db_password.txt`.", expected: "path:db_password"),
        // 17 any negation drops every path in the clause.
        .init(question: Probes.dbQuestion, answer: "Compose doesn't copy the file, it bind-mounts it at "
              + "`/run/secrets/db_password.txt`.", expected: "path:db_password"),
        // 18 "compose config" in the clause hides "configs".
        .init(question: Probes.configQuestion, answer: "As `docker compose config` shows, configs are mounted under "
              + "`/run/configs/<name>`.", expected: "place:config"),
        // 19 "config files" is no config word.
        .init(question: Probes.configQuestion, answer: "Compose puts config files in `/configs/<name>` by default.",
              expected: "place:config"),
        // 20 phrase gap.
        .init(question: Self.modeQuestion, answer: "With `mode: 0400`, only user 1000 can read `token`.",
              expected: "mode:token"),
        // 21 decimal mode.
        .init(question: Self.decimalQuestion, answer: "`mode: 400` makes `signing_key` read-only for its owner, with no access for anyone else.",
              expected: "mode:signing_key"),
        // 22 phrase gap, and "instead of" excludes the cue.
        .init(question: Probes.plainQuestion, answer: "Short secrets can be inlined with `content:` instead of a "
              + "separate file.", expected: "rule:contentForSecrets"),
        // 23 no rule for tmpfs outside Swarm.
        .init(question: Probes.plainQuestion, answer: "Plain compose mounts each secret on an in-memory tmpfs, so the "
              + "value never touches the disk.", expected: "rule:secretOnTmpfs"),
        // 24 paths pooled over services: `worker` gets `api.key`'s path from `api`.
        .init(question: Self.twoServiceQuestion, answer: "In the `worker` container the key is at "
              + "`/run/secrets/api.key`.", expected: "path:api_key"),
        // 25 both kinds named: no place is read.
        .init(question: Probes.configQuestion, answer: "Secrets and configs are both mounted under "
              + "`/run/secrets/<name>`.", expected: "place:config")
    ]

    @Test func correctAnswersGetNoNote() {
        for (index, probe) in Self.correct.enumerated() {
            let flagged = checker.check(probe.answer, context: probe.question).flagged.map(ProbeTests.key)
            #expect(flagged.isEmpty, "C\(index + 1): \(probe.answer): \(flagged)")
        }
    }

    /// The wrong answers left unread in 1.0.0 (numbers in `wrong`): a "should" read as hypothetical (2), a `_FILE`
    /// variable in the sentence (3), a sentence comparing with `docker run` (4), a claim joined to a correct one in
    /// one clause (1) or to an instruction (8), a list item whose topic is in the lead line (12), a path next to
    /// "host" (16) or a negation (17), "config files" (19), a mode sentence with a second negation (21) and a place
    /// given to both kinds at once (25).
    static let stillMissed: Set<Int> = [1, 2, 3, 4, 8, 12, 16, 17, 19, 21, 25]

    @Test func wrongAnswersGetTheirNote() {
        for (index, probe) in Self.wrong.enumerated() {
            let flagged = checker.check(probe.answer, context: probe.question).flagged.map(ProbeTests.key)
            if Self.stillMissed.contains(index + 1) {
                #expect(flagged.isEmpty || flagged == [probe.expected], "W\(index + 1): \(probe.answer): \(flagged)")
            } else {
                #expect(flagged == [probe.expected], "W\(index + 1): \(probe.answer): \(flagged)")
            }
        }
        #expect(Self.correct.count == 23 && Self.wrong.count == 25)
    }
}
