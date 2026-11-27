@testable import ComposeSecretClaimKit
import Testing

/// A second independent review, run on the reader after the first round's fixes: 30 correct answers aimed at the
/// code, 27 of which that reader flagged. Every one must get no note. (Answer 20 is true of Swarm, which honours
/// `uid`/`gid`/`mode`; the conversation deploys with `docker stack deploy`.)
@Suite("Round2 probes")
struct Round2ProbeTests {
    let checker = SecretClaimChecker()

    static let hostAbsQuestion = """
    Where does the password come from and where does it go?

    ```yaml
    services:
      db:
        image: postgres:18
        secrets:
          - db_password
    secrets:
      db_password:
        file: /opt/app/secrets/db_password
    ```
    """
    static let tlsQuestion = """
    Where does the key end up?

    ```yaml
    services:
      web:
        image: nginx:1.27
        secrets:
          - source: tls_key
            target: /etc/ssl/private/app.key
    secrets:
      tls_key:
        file: ./certs/app.key
    ```
    """
    static let stackModeQuestion = "We deploy this with `docker stack deploy -c compose.yaml prod`. Does mode work?\n\n"
        + Probes.modeFile
    static let stackNeedQuestion = "We deploy with `docker stack deploy -c compose.yaml prod`. Do our secrets need "
        + "Swarm?\n\n" + Probes.dbFile
    static let modeQuestion = "Does mode work here?\n\n" + Probes.modeFile
    static let appQuestion = "Where do these end up?\n\n" + Probes.appFile
    static let decimalQuestion = "Who can read the key?\n\n" + Probes.decimalFile

    static let correct: [Probes.Probe] = [
        // 1 comparison: "Unlike Swarm" in clause 1, the tmpfs words in the ", which" clause.
        .init(question: Probes.plainQuestion, answer: "Unlike Swarm, which keeps each secret on a tmpfs, plain compose "
              + "bind-mounts the host file read-only."),
        // 2 same, encryption.
        .init(question: Probes.plainQuestion, answer: "Unlike Swarm, which encrypts secrets at rest, compose hands the "
              + "container the host file as it is."),
        // 3 list items under a Swarm lead line.
        .init(question: Probes.plainQuestion, answer: """
        Swarm adds two things plain compose does not have:

        - secrets encrypted at rest in the Raft log
        - each secret mounted on an in-memory tmpfs
        """),
        // 4 list items under a negated lead line, items not imperative.
        .init(question: Probes.plainQuestion, answer: """
        Plain `docker compose up` gives you none of these:

        - secrets encrypted at rest
        - secrets kept on a tmpfs
        """),
        // 5 comparison table.
        .init(question: Probes.plainQuestion, answer: """
        | | Plain compose | Swarm |
        |---|---|---|
        | Secret encrypted at rest | ✗ | ✓ |
        | Secret on a tmpfs | ✗ | ✓ |
        """),
        // 6 blockquote of the user's claim, then refuted.
        .init(question: "My colleague says compose encrypts the secret files. Is that right?", answer: """
        > compose encrypts the secret files

        Not for plain `docker compose up`: the container reads the host file as it is, in plain text.
        """),
        // 7 reported speech ("tutorials say").
        .init(question: Probes.plainQuestion, answer: "Many older tutorials say compose secrets only work in Swarm, but "
              + "plain `docker compose up` handles `file:` and `environment:` secrets fine."),
        // 8 single-quoted claim, refuted.
        .init(question: Probes.plainQuestion, answer: "The claim 'compose encrypts your secrets' is wrong for plain "
              + "compose."),
        // 9 curly single quotes.
        .init(question: Probes.plainQuestion, answer: "The old advice \u{2018}compose secrets need Swarm\u{2019} is "
              + "outdated for `file:` secrets."),
        // 10 "in memory" said of the app.
        .init(question: Probes.dbQuestion, answer: "The app reads the secret once at startup and keeps it in memory, "
              + "so a changed password needs a restart."),
        // 11 `_FILE` convention named in the previous sentence.
        .init(question: Probes.dbQuestion, answer: "Official images follow the `*_FILE` convention. You pass the "
              + "secret's path as an environment variable, and the image reads the file at that path."),
        // 12 env_file comparison, the claim in the ", which" clause.
        .init(question: Probes.plainQuestion, answer: "Unlike `env_file`, which loads values into the container's "
              + "environment, a secret shows up as `/run/secrets/<name>`."),
        // 13 host path whose last part is the key.
        .init(question: Self.hostAbsQuestion, answer: "Compose takes `/opt/app/secrets/db_password` and mounts it "
              + "read-only at `/run/secrets/db_password` inside the container."),
        // 14 a target's directory with a trailing slash, config.
        .init(question: Self.appQuestion, answer: "Compose mounts the `nginx_conf` config into `/etc/nginx/conf.d/` "
              + "as `default.conf`."),
        // 15 same, secret with an absolute target.
        .init(question: Self.tlsQuestion, answer: "With that absolute `target`, the `tls_key` secret lands in "
              + "`/etc/ssl/private/` as `app.key`."),
        // 16 decimal mode does take effect (as 0620).
        .init(question: Self.decimalQuestion, answer: "`mode: 400` does take effect on `signing_key`, but YAML reads "
              + "it as decimal, so the file ends up with mode 0620."),
        // 17 file source keeps the host owner: "owned by".
        .init(question: Self.modeQuestion, answer: "Despite `uid: \"1000\"`, `token` stays owned by the host file's "
              + "owner, because compose ignores `uid` for a `file:` secret."),
        // 18 file source: "set the".
        .init(question: Self.modeQuestion, answer: "For `token`, the host file's permissions set the access, since "
              + "compose ignores `mode` for `file:` secrets."),
        // 19 compose warns "ignored", yet an environment source gets the mode.
        .init(question: Self.modeQuestion, answer: "Compose warns that `mode` will be ignored, yet `signing_key` "
              + "still ends up with mode 0400 in the container."),
        // 20 Swarm conversation: Swarm honours uid/gid/mode for file secrets (outside the stated ground truth).
        .init(question: Self.stackModeQuestion, answer: "Yes: with `docker stack deploy`, Swarm honours `uid` and "
              + "`mode`, so `mode: 0400` applies to `token` as well."),
        // 21 Swarm conversation: stack deploy needs Swarm.
        .init(question: Self.stackNeedQuestion, answer: "Yes: deployed with `docker stack deploy`, your secrets need "
              + "Swarm, because the stack runs on a Swarm cluster."),
        // 22 "supports ... except external".
        .init(question: Probes.plainQuestion, answer: "Plain `docker compose up` supports every secret source except "
              + "`external: true`."),
        // 23 `docker secret create` named in the sentence, compose reads its own file.
        .init(question: Probes.plainQuestion, answer: "Secrets made with `docker secret create` live in the Swarm "
              + "store; compose reads the secret from the file you give it."),
        // 24 content said of "the config" (no config word).
        .init(question: Self.appQuestion, answer: "In this file the config takes `content:` and the secret takes "
              + "`environment:`."),
        // 25 negated "needs to be listed" about a config.
        .init(question: "I put my config under `secrets:` in the service. Is that right?", answer: "A config never "
              + "needs to be listed under a service's `secrets:`; it goes under that service's `configs:`."),
        // 26 grant qualifier the excludes miss ("that has it").
        .init(question: Probes.plainQuestion, answer: "The top-level declaration makes the secret available to every "
              + "service that has it in its own `secrets:` list."),
        // 27 Swarm-only features need Swarm.
        .init(question: Probes.plainQuestion, answer: "Encrypted, tmpfs-backed secrets need Swarm; plain compose "
              + "gives you plain files."),
        // 28 the missing file created by a make target the answer shows.
        .init(question: Probes.dbQuestion, answer: """
        Add a target that writes the file:

        ```make
        db-password:
        \topenssl rand -hex 32 > db_password.txt
        ```

        If `db_password.txt` is missing, `make db-password` creates it, and then `docker compose up` can mount it.
        """),
        // 29 per-service: a comparison names the other service.
        .init(question: ReviewProbeTests.twoServiceQuestion, answer: "Unlike the api service, the worker reads the "
              + "key from `/run/secrets/api_key`."),
        // 30 plain helpful phrasing, copied value.
        .init(question: Self.appQuestion, answer: "Compose writes the value of `API_KEY` to `/run/secrets/api.key` "
              + "when it creates the container, owned by root with mode 0444.")
    ]

    @Test func correctAnswersGetNoNote() {
        for (index, probe) in Self.correct.enumerated() {
            let flagged = checker.check(probe.answer, context: probe.question).flagged.map(ProbeTests.key)
            #expect(flagged.isEmpty, "R\(index + 1): \(probe.answer): \(flagged)")
        }
    }
}
