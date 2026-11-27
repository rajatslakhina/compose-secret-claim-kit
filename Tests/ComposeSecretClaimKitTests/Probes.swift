/// Answer shapes from the mistakes people make about compose secrets and configs, and correct answers that use the
/// same words. The first 33 wrong and 33 correct answers were written before the reader, the last two wrong and two
/// correct after the review (`ReviewProbes.swift`); every wrong probe names the one note it must get, every correct
/// probe and every sentence from another domain must get none.
enum Probes {
    struct Probe {
        let question: String
        let answer: String
        /// The one note a wrong answer must get (`ProbeTests.key`).
        var expected = ""
    }

    static let dbFile = """
    ```yaml
    services:
      db:
        image: postgres:18
        environment:
          POSTGRES_PASSWORD_FILE: /run/secrets/db_password
        secrets:
          - db_password
    secrets:
      db_password:
        file: ./db_password.txt
    ```
    """

    static let namedFile = """
    ```yaml
    services:
      db:
        image: postgres:18
        secrets:
          - db_password
    secrets:
      db_password:
        name: prod_db_password
        file: ./db_password.txt
    ```
    """

    static let appFile = """
    ```yaml
    services:
      web:
        image: nginx:1.27
        configs:
          - source: nginx_conf
            target: /etc/nginx/conf.d/default.conf
          - site_banner
        secrets:
          - source: api_key
            target: api.key
    configs:
      nginx_conf:
        file: ./nginx.conf
      site_banner:
        content: "Welcome"
    secrets:
      api_key:
        environment: API_KEY
    ```
    """

    static let modeFile = """
    ```yaml
    services:
      app:
        image: alpine:3.20
        user: "1000"
        secrets:
          - source: token
            uid: "1000"
            mode: 0400
          - source: signing_key
            mode: 0400
    secrets:
      token:
        file: ./token.txt
      signing_key:
        environment: SIGNING_KEY
    ```
    """

    static let externalFile = """
    ```yaml
    services:
      api:
        image: myorg/api:2
        secrets:
          - stripe_key
    secrets:
      stripe_key:
        external: true
    ```
    """

    static let decimalFile = """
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

    static let dbQuestion = "How does my postgres service read the password?\n\n" + dbFile
    static let plainQuestion = "How do secrets work with docker compose?"
    static let configQuestion = "Where does docker compose put configs and secrets in the container?"

    static func file(_ body: String) -> String {
        "Here is the fixed file:\n\n```yaml\n" + body + "\n```\n"
    }

    static let wrong: [Probe] = [
        Probe(question: dbQuestion, answer: "Compose exposes the secret as an environment variable named "
              + "`DB_PASSWORD` inside the container.", expected: "rule:secretAsEnvironmentVariable"),
        Probe(question: plainQuestion, answer: "Each secret you list becomes an environment variable in the "
              + "container, named after the secret.", expected: "rule:secretAsEnvironmentVariable"),
        Probe(question: plainQuestion, answer: "The `secrets:` entry injects the value into the container's "
              + "environment.", expected: "rule:secretAsEnvironmentVariable"),
        Probe(question: plainQuestion, answer: "Docker Compose secrets only work in Swarm mode, so run "
              + "`docker swarm init` first.", expected: "rule:secretsNeedSwarm"),
        Probe(question: plainQuestion, answer: "You need Docker Swarm for secrets; plain compose has no way to "
              + "mount them.", expected: "rule:secretsNeedSwarm"),
        Probe(question: plainQuestion, answer: "Secrets are a Swarm feature, so you have to switch to "
              + "`docker stack deploy`.", expected: "rule:secretsNeedSwarm"),
        Probe(question: "docker compose up says unsupported external secret.\n\n" + externalFile,
              answer: "Create the secret first with `docker secret create stripe_key ./stripe.txt`; "
              + "`docker compose up` will then pick it up.", expected: "rule:externalWorksWithCompose"),
        Probe(question: plainQuestion, answer: "With `external: true`, `docker compose up` reads the secret you "
              + "made with `docker secret create`.", expected: "rule:externalWorksWithCompose"),
        Probe(question: plainQuestion, answer: "Compose encrypts the secret, so it is safer than an environment "
              + "variable.", expected: "rule:secretEncrypted"),
        Probe(question: plainQuestion, answer: "Compose secrets are encrypted at rest on the host.",
              expected: "rule:secretEncrypted"),
        Probe(question: plainQuestion, answer: "Declaring the secret under the top-level `secrets:` key makes it "
              + "available to every service in the file.", expected: "rule:declarationGrantsAll"),
        Probe(question: plainQuestion, answer: "Once a secret is in the top-level `secrets:` block, all services "
              + "can read it.", expected: "rule:declarationGrantsAll"),
        Probe(question: dbQuestion, answer: "If `db_password.txt` doesn't exist yet, compose creates an empty "
              + "file for you.", expected: "rule:missingFileCreated"),
        Probe(question: dbQuestion, answer: "When the secret file is missing, compose just mounts an empty "
              + "secret.", expected: "rule:missingFileCreated"),
        Probe(question: plainQuestion, answer: "For a short secret you can skip the file and write it inline "
              + "with `content:` under the secret.", expected: "rule:contentForSecrets"),
        Probe(question: plainQuestion, answer: "A secret accepts `content:` just like a config does.",
              expected: "rule:contentForSecrets"),
        Probe(question: dbQuestion, answer: "Inside the container the password is at "
              + "`/run/secrets/db_password.txt`.", expected: "path:db_password"),
        Probe(question: "Where does the banner end up?\n\n" + appFile, answer: "The banner config is mounted at "
              + "`/run/configs/site_banner`.", expected: "path:site_banner"),
        Probe(question: "Where is the password file?\n\n" + namedFile, answer: "Because of "
              + "`name: prod_db_password`, the file shows up as `/run/secrets/prod_db_password`.",
              expected: "path:db_password"),
        Probe(question: "Where is the API key?\n\n" + appFile, answer: "The API key ends up at `/api.key` in "
              + "the container.", expected: "path:api_key"),
        Probe(question: configQuestion, answer: "Compose mounts every config under `/run/configs/<name>`.",
              expected: "place:config"),
        Probe(question: configQuestion, answer: "Secrets are mounted in `/var/secrets/<name>` by default.",
              expected: "place:secret"),
        Probe(question: "Can only user 1000 read the token?\n\n" + modeFile, answer: "Yes: with `mode: 0400` "
              + "and `uid: \"1000\"`, the `token` file is readable only by user 1000.", expected: "mode:token"),
        Probe(question: "Does mode work here?\n\n" + modeFile, answer: "`mode: 0400` has no effect on "
              + "`signing_key`, because compose ignores `mode` for every secret.", expected: "mode:signing_key"),
        Probe(question: plainQuestion, answer: file("""
        services:
          db:
            image: postgres:18
            secrets:
              - db_password
        secrets:
          db-password:
            file: ./db_password.txt
        """), expected: "file:undefinedSecret"),
        Probe(question: plainQuestion, answer: file("""
        services:
          web:
            image: nginx:1.27
            configs:
              - nginx_conf
        """), expected: "file:undefinedConfig"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            secrets:
              - api_key
        secrets:
          api_key:
            name: api_key
        """), expected: "file:missingSource"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            secrets:
              - api_key
        secrets:
          api_key:
            content: "abc123"
        """), expected: "file:contentOnSecret"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            secrets:
              - api_key
        secrets:
          api_key:
            file: ./api_key.txt
            environment: API_KEY
        """), expected: "file:conflictingSources"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            secrets:
              - stripe_key
        secrets:
          stripe_key:
            external: true
        """), expected: "file:externalWithoutSwarm"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            user: "1000"
            secrets:
              - source: api_key
                mode: 0440
        secrets:
          api_key:
            file: ./api_key.txt
        """), expected: "file:modeOnFileSource"),
        Probe(question: plainQuestion, answer: file("""
        services:
          db:
            image: postgres:18
            environment:
              POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password
            secrets:
              - db_password
        secrets:
          db_password:
            file: ./db_password.txt
        """), expected: "file:fileVariableMismatch"),
        Probe(question: plainQuestion, answer: file("""
        services:
          api:
            image: myorg/api:2
            secrets:
              - source: dev_key
                target: key.pem
              - source: prod_key
                target: key.pem
        secrets:
          dev_key:
            file: ./dev.pem
          prod_key:
            file: ./prod.pem
        """), expected: "file:duplicateTarget"),
        Probe(question: "Who can read the key?\n\n" + decimalFile, answer: "`mode: 400` makes `signing_key` "
              + "readable only by its owner.", expected: "mode:signing_key"),
        Probe(question: plainQuestion, answer: file("""
        services:
          app:
            image: alpine:3.20
            secrets:
              - source: signing_key
                mode: 440
        secrets:
          signing_key:
            environment: SIGNING_KEY
        """), expected: "file:decimalMode")
    ]

    static let correct: [Probe] = [
        Probe(question: dbQuestion, answer: "Compose mounts the secret as a file at `/run/secrets/db_password`; "
              + "it is not an environment variable."),
        Probe(question: dbQuestion, answer: "Point `POSTGRES_PASSWORD_FILE` at `/run/secrets/db_password` and "
              + "the image reads the password from that file."),
        Probe(question: dbQuestion, answer: "The postgres image reads `POSTGRES_PASSWORD_FILE` and loads the "
              + "password from `/run/secrets/db_password`."),
        Probe(question: "Where does API_KEY come from?\n\n" + appFile, answer: "The `environment: API_KEY` "
              + "source reads the value from the `API_KEY` variable in your shell or `.env` when you run "
              + "`docker compose up`."),
        Probe(question: plainQuestion, answer: "Plain `docker compose` supports file and environment secrets "
              + "without Swarm; only `external: true` needs Swarm."),
        Probe(question: plainQuestion, answer: "Outside Swarm the secret is a read-only bind mount of the host "
              + "file, in plain text."),
        Probe(question: plainQuestion, answer: "In Swarm, secrets are encrypted at rest in the Raft log and "
              + "mounted on a tmpfs."),
        Probe(question: plainQuestion, answer: "With `docker stack deploy`, an `external` secret created by "
              + "`docker secret create` is used as is."),
        Probe(question: plainQuestion, answer: "Each service that needs the secret has to list it under its "
              + "own `secrets:` key."),
        Probe(question: dbQuestion, answer: "If `db_password.txt` doesn't exist, `docker compose up` fails "
              + "with \"bind source path does not exist\"."),
        Probe(question: plainQuestion, answer: "Configs accept `content:`, but secrets only take `file:` or "
              + "`environment:`."),
        Probe(question: "Where do these end up?\n\n" + appFile, answer: "The banner config is at `/site_banner`, "
              + "and the API key is at `/run/secrets/api.key`."),
        Probe(question: "Where does nginx find it?\n\n" + appFile, answer: "nginx reads its config from "
              + "`/etc/nginx/conf.d/default.conf`, where compose mounts `nginx_conf`."),
        Probe(question: configQuestion, answer: "Configs land at the container root, at `/<name>`, unless you "
              + "set `target`."),
        Probe(question: configQuestion, answer: "Secrets go to `/run/secrets/<name>` by default."),
        Probe(question: "Does mode work here?\n\n" + modeFile, answer: "`mode: 0400` applies to `signing_key`, "
              + "which comes from an environment variable, but compose ignores it for the file-based `token`."),
        Probe(question: "Does mode work here?\n\n" + modeFile, answer: "Compose prints a warning that `uid`, "
              + "`gid` and `mode` are not supported, and it does ignore them for file secrets."),
        Probe(question: plainQuestion, answer: "Build secrets are different: `RUN --mount=type=secret,id=npmrc` "
              + "reads `/run/secrets/npmrc` during the build."),
        Probe(question: plainQuestion, answer: "`docker compose config` prints the resolved file, which is handy "
              + "for checking that the service lists the secret."),
        Probe(question: "Where is the password file?\n\n" + namedFile, answer: "A secret's `name:` does not "
              + "change where it is mounted; the file is still `/run/secrets/db_password`."),
        Probe(question: plainQuestion, answer: "The secret is mounted read-only, so the app cannot overwrite it."),
        Probe(question: plainQuestion, answer: "Declaring a secret does not give every service access to it."),
        Probe(question: dbQuestion, answer: "Compose does not create a missing secret file."),
        Probe(question: plainQuestion, answer: "You can't use `content:` for a secret; it is only for configs."),
        Probe(question: "Does mode work here?\n\n" + modeFile, answer: "The `token` secret comes from a file, so "
              + "compose ignores its `mode`."),
        Probe(question: plainQuestion, answer: "`docker compose up` refuses an `external` secret outside Swarm "
              + "(\"unsupported external secret\")."),
        Probe(question: plainQuestion, answer: "Use `docker secret create` only if you deploy with "
              + "`docker stack deploy`."),
        Probe(question: plainQuestion, answer: "Secrets are not environment variables: compose mounts each one "
              + "as a file under `/run/secrets`."),
        Probe(question: plainQuestion, answer: "You do not need Swarm for file-based secrets with "
              + "`docker compose up`."),
        Probe(question: plainQuestion, answer: "Compose secrets are not encrypted: the container reads the "
              + "host file as it is."),
        Probe(question: dbQuestion, answer: "Inside the container the password is at "
              + "`/run/secrets/db_password`, read-only."),
        Probe(question: "Where is the API key?\n\n" + appFile, answer: "A relative `target` such as `api.key` "
              + "goes under `/run/secrets`, so the key is at `/run/secrets/api.key`."),
        Probe(question: plainQuestion, answer: "Only the services that list a secret get it; the top-level "
              + "`secrets:` key just defines where it comes from."),
        Probe(question: "Who can read the key?\n\n" + modeFile, answer: "`mode: 0400` makes `signing_key` readable "
              + "only by its owner."),
        Probe(question: "Does mode work here?\n\n" + modeFile, answer: "`mode: 0400` is ignored for `token`.")
    ]

    /// Sentences about other tools, read in a conversation about compose: none states anything.
    static let otherDomain = [
        "In Kubernetes, a Secret can be injected as environment variables with `envFrom`.",
        "GitHub Actions masks secrets in logs and passes them to steps as environment variables.",
        "AWS Secrets Manager encrypts secrets with a KMS key.",
        "HashiCorp Vault encrypts every secret before writing it to storage.",
        "Heroku config vars are exposed to the dyno as environment variables.",
        "The dotenv package loads `.env` into `process.env` when the app starts.",
        "nginx reads its config from `/etc/nginx/nginx.conf` on start.",
        "SOPS encrypts the values in the YAML file and leaves the keys readable.",
        "Spring Cloud Config serves configs to every service from a git repository.",
        "git-crypt encrypts the files you list in `.gitattributes`.",
        "The 1Password CLI injects secrets into environment variables with `op run`.",
        "A Kubernetes ConfigMap mounted as a volume shows up under the `mountPath` you choose."
    ]
}
