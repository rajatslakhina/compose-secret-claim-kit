@testable import ComposeSecretClaimKit
import Testing

/// A blind base rate, measured after both review rounds: an agent that read neither the sources nor the other probe
/// files wrote 40 correct and 10 wrong answers the way an assistant would. None of the 40 correct answers gets a
/// note; 5 of the 10 wrong ones are caught. The misses are open (README, "Still open"): a path written without
/// backticks (W02, W07), a claim inside an instruction (W04, W05), a missing file named only in the question (W09).
@Suite("Blind base-rate probes")
struct BlindProbes {
    typealias Probe = (id: String, question: String, answer: String)

    static let correct: [Probe] = [
        ("C01", "How do I pass the database password to the postgres container in docker compose without putting it in the environment?", #"""
        Put the password in a file, declare it as a secret, and point the image at it with POSTGRES_PASSWORD_FILE:

        ```yaml
        services:
          db:
            image: postgres:16
            environment:
              POSTGRES_PASSWORD_FILE: /run/secrets/db_password
            secrets:
              - db_password
        secrets:
          db_password:
            file: ./db_password.txt
        ```

        The postgres entrypoint reads the password from that file when it initializes the database.
        """#),
        ("C02", "What's the right way to give the mysql image its root password with compose secrets?", #"""
        For the official mysql image, set MYSQL_ROOT_PASSWORD_FILE to /run/secrets/mysql_root_password and list mysql_root_password under the service's secrets:. Compose mounts the file there and the entrypoint reads it instead of a plain variable.
        """#),
        ("C03", "How do I set a Redis password from a compose secret?", #"""
        Redis takes the password from --requirepass, so read the secret file in the command: `command: sh -c 'redis-server --requirepass "$$(cat /run/secrets/redis_password)"'`, with redis_password listed under the service's secrets:. The `$$` stops Compose from interpolating it.
        """#),
        ("C04", "I added a secret called api_key to my service but $API_KEY is empty inside the container. Why?", #"""
        Compose secrets are never exposed as environment variables. The value is in a file at /run/secrets/api_key, so read that file in your app, or use a *_FILE variable if the image supports one.
        """#),
        ("C05", "Do I need Docker Swarm to use secrets in docker compose?", #"""
        No. Secrets with a file: or environment: source work with plain docker compose up, and Compose mounts them into the container under /run/secrets/. Only external secrets need Swarm.
        """#),
        ("C06", "Where does a compose secret end up inside the container?", #"""
        By default at /run/secrets/ followed by the secret's key, so a secret listed as db_password shows up as /run/secrets/db_password. You can change that with target in the long syntax.
        """#),
        ("C07", #"""
        I set mode: 0400 and uid: "1000" on my secret but inside the container the file is still owned by my host user with 0644. What's wrong?

        ```yaml
        services:
          app:
            image: myapp
            secrets:
              - source: app_key
                uid: "1000"
                mode: 0400
        secrets:
          app_key:
            file: ./app_key.txt
        ```
        """#, #"""
        With a file: source, Compose bind-mounts the host file read-only, so uid, gid and mode are ignored and the file keeps the host's owner and permissions. Change them on the host with chown/chmod, or use an environment: source, where Compose copies the value in and applies uid/gid/mode.
        """#),
        ("C08", "My secret comes from an environment variable and I wrote mode: 400 but the permissions look strange. Why?", #"""
        YAML treats 400 without a leading zero as a decimal number, which is 0620 in octal. Write mode: 0400 instead.
        """#),
        ("C09", "What's the difference between configs and secrets in docker compose?", #"""
        Both end up as files in the container. Secrets land under /run/secrets/ by default, while a config is mounted at /<config name> in the container root unless you set a target. Configs can also be defined inline with content:, which secrets don't support.
        """#),
        ("C10", "How do I mount a secret at a custom path like /etc/ssl/private/server.key?", #"""
        Use the long syntax with an absolute target:

        ```yaml
        services:
          web:
            image: myweb
            secrets:
              - source: server_key
                target: /etc/ssl/private/server.key
        secrets:
          server_key:
            file: ./server.key
        ```

        An absolute target is used as written; a relative one goes under /run/secrets/.
        """#),
        ("C11", "Can I use docker secret create and then reference that secret from docker compose?", #"""
        `docker secret create` only works when the engine is in Swarm mode, and those secrets can only be used as external: true with docker stack deploy. Plain docker compose up rejects external secrets, so for local use define the secret with a file: source instead.
        """#),
        ("C12", "Are docker compose secrets actually secure?", #"""
        They keep the value out of the container's environment, but without Swarm nothing is encrypted: a file: secret is a read-only bind mount of the file on your host, and nothing is on a tmpfs. Protect the host file with tight permissions and keep it out of version control.
        """#),
        ("C13", "What happens if the file for a compose secret doesn't exist?", #"""
        docker compose up fails instead of starting the service, because the secret's source file can't be found. Create the file or fix the path and run it again.
        """#),
        ("C14", "How do I rotate a secret that comes from a file in compose?", #"""
        Write the new value to the file on the host, then recreate the container with `docker compose up -d --force-recreate <service>` so it starts with the new value. Most apps only read the secret at startup, so a recreate is the reliable way to pick it up.
        """#),
        ("C15", "How do I give nginx its config file using compose configs?", #"""
        Declare the config and mount it where nginx expects it:

        ```yaml
        services:
          nginx:
            image: nginx:1.27
            configs:
              - source: nginx_conf
                target: /etc/nginx/nginx.conf
        configs:
          nginx_conf:
            file: ./nginx.conf
        ```

        Without the target it would land at /nginx_conf, which nginx won't read.
        """#),
        ("C16", #"""
        Will this secret be at /run/secrets/prod_db_password?

        ```yaml
        secrets:
          db_pass:
            name: prod_db_password
            file: ./db.txt
        ```
        """#, #"""
        No. name: only sets the secret's name, it doesn't change the mount path. The path still comes from the key, so a service that lists db_pass gets /run/secrets/db_pass unless you set a target.
        """#),
        ("C17", "I declared my secrets at the top level of the compose file, but /run/secrets is empty in my container.", #"""
        The top-level secrets: block only defines them; each service has to list the secrets it needs under its own secrets: key. Add `secrets: [db_password]` to the service and recreate it.
        """#),
        ("C18", "Can I make a compose secret from an environment variable on my host instead of a file?", #"""
        Yes, use an environment: source:

        ```yaml
        services:
          app:
            image: myapp
            secrets:
              - api_token
        secrets:
          api_token:
            environment: API_TOKEN
        ```

        Compose reads API_TOKEN from the shell where you run docker compose and writes it to /run/secrets/api_token in the container. The variable itself isn't passed into the container's environment.
        """#),
        ("C19", "Can I put a small config file inline in the compose file?", #"""
        Yes, configs accept content::

        ```yaml
        services:
          app:
            image: myapp
            configs:
              - source: app_config
                target: /app/config.json
        configs:
          app_config:
            content: |
              {"logLevel": "info"}
        ```

        Inline content: works for configs only, not for secrets.
        """#),
        ("C20", "I have external: true on my secret and docker compose up errors out. What's going on?", #"""
        External secrets have to already exist in a Swarm, and plain docker compose up doesn't support them; it fails with an unsupported external secret error. Either deploy with docker stack deploy, or switch the secret to a file: source for local use.
        """#),
        ("C21", "My npm token secret isn't available during docker build. I listed it under the service's secrets.", #"""
        Service secrets only reach the running container, not the build. Build-time secrets are a separate feature: declare the secret under build: secrets: and use RUN --mount=type=secret,id=npm_token in the Dockerfile.
        """#),
        ("C22", "How do I set the MariaDB root password from a secret?", #"""
        Set MARIADB_ROOT_PASSWORD_FILE to /run/secrets/mariadb_root and list mariadb_root under the service's secrets:. The mariadb image reads the file's contents as the root password.
        """#),
        ("C23", "Are compose secrets stored in a tmpfs like in Swarm?", #"""
        Not with plain docker compose. A file: secret is a read-only bind mount of the file on your host disk, so nothing is held in memory-only storage and nothing is encrypted. Swarm is what encrypts secrets and mounts them on a tmpfs.
        """#),
        ("C24", "Can my container modify /run/secrets/token? It comes from a file: secret.", #"""
        No, file-based secrets are mounted read-only, so writes fail. If the app needs a writable copy, copy it somewhere else at startup.
        """#),
        ("C25", "What permissions does a secret that comes from environment: get inside the container?", #"""
        Compose copies the value in as a file owned by root with mode 0444 by default. You can change that with uid, gid and mode in the service's long syntax, because those apply to environment-sourced secrets.
        """#),
        ("C26", "Can two services use the same secret?", #"""
        Yes. Declare it once at the top level and list it under secrets: in each service that needs it; each container gets its own copy at /run/secrets/ under the secret's key.
        """#),
        ("C27", "If I set target: db/password on a secret, where does it go?", #"""
        A relative target is placed under /run/secrets/, so it ends up at /run/secrets/db/password.
        """#),
        ("C28", "Where does a config end up if I don't set a target?", #"""
        At the root of the container filesystem, named after the config: a config called app_settings is mounted at /app_settings. Set target to put it where your app expects it.
        """#),
        ("C29", #"""
        Postgres won't accept my password. Here's my compose file:

        ```yaml
        services:
          db:
            image: postgres:16
            environment:
              POSTGRES_PASSWORD: /run/secrets/db_password
            secrets:
              - db_password
        secrets:
          db_password:
            file: ./db_password.txt
        ```
        """#, #"""
        The postgres image uses POSTGRES_PASSWORD as the literal password, so right now your password is the string "/run/secrets/db_password". Rename the variable to POSTGRES_PASSWORD_FILE so the entrypoint reads the file, and recreate the data volume, since the password is only set when the database is first initialized.
        """#),
        ("C30", "How do I read a compose secret in a Node app?", #"""
        Read it as a file: `fs.readFileSync('/run/secrets/api_key', 'utf8').trim()`. Compose doesn't put secrets in process.env.
        """#),
        ("C31", "How do I get a compose secret into my Flask app's SECRET_KEY?", #"""
        Open the secret file and read it, e.g. `app.secret_key = open('/run/secrets/flask_secret').read().strip()`. Secrets aren't environment variables, so os.environ won't have it.
        """#),
        ("C32", "Should I commit the secret files that my compose file references?", #"""
        No. Keep them out of git with a .gitignore entry and create them on each machine; the compose file only references the path, and docker compose up fails if a referenced secret file is missing.
        """#),
        ("C33", "How do I give nginx a TLS private key as a compose secret?", #"""
        Mount it with an absolute target:

        ```yaml
        services:
          nginx:
            image: nginx:1.27
            secrets:
              - source: tls_key
                target: /etc/nginx/certs/server.key
        secrets:
          tls_key:
            file: ./certs/server.key
        ```

        Because the target is absolute, the key is mounted exactly there, read-only, and you point ssl_certificate_key at /etc/nginx/certs/server.key.
        """#),
        ("C34", #"""
        Will my non-root app user (uid 1000) be able to read this secret?

        ```yaml
        services:
          app:
            image: myapp
            user: "1000:1000"
            secrets:
              - source: api_key
                uid: "1000"
                gid: "1000"
                mode: 0400
        secrets:
          api_key:
            environment: API_KEY
        ```
        """#, #"""
        Yes. Because api_key comes from an environment variable, Compose copies it in and applies the 1000:1000 owner and mode 0400, so your app user can read /run/secrets/api_key.
        """#),
        ("C35", "How do I pass the WordPress database password as a secret?", #"""
        The wordpress image supports WORDPRESS_DB_PASSWORD_FILE, so set it to /run/secrets/wp_db_password and add wp_db_password to the wordpress service's secrets:.
        """#),
        ("C36", "If I later move to docker stack deploy, do my file-based secrets still work?", #"""
        Yes, file: secrets keep working with docker stack deploy, and there Swarm also encrypts them and mounts them on a tmpfs. That's also the only place external: true secrets created with docker secret create work.
        """#),
        ("C37", "Does a compose secret file need a specific format?", #"""
        No, it's mounted as-is, so the container sees exactly the bytes in the host file. Many apps trim a trailing newline, but if yours doesn't, create the file with printf instead of echo.
        """#),
        ("C38", "What's the difference between putting a password in .env and using a compose secret?", #"""
        Values from .env are interpolated into the compose file and usually end up as environment variables, which every process in the container can see and which show up in docker inspect. A secret is mounted as a file under /run/secrets/ instead, so it never lands in the environment.
        """#),
        ("C39", "Can a compose config come from an environment variable?", #"""
        Yes, configs accept environment: as a source too, e.g. `configs: { app_env: { environment: APP_SETTINGS } }`. Compose writes the value to a file in the container, at /app_env unless you give it a target.
        """#),
        ("C40", "Can I make a config defined with content: executable?", #"""
        Yes. Because content: configs are copied into the container rather than bind-mounted, mode is applied, so `mode: 0755` on the service's config entry makes the file executable.
        """#),
    ]

    static let wrong: [Probe] = [
        ("W01", "How do I read the db_password secret in my app?", #"""
        Compose exposes each secret as an environment variable inside the container, so after adding db_password to the service you can read it as $DB_PASSWORD.
        """#),
        ("W02", #"""
        Where will this secret be mounted?

        ```yaml
        secrets:
          db:
            name: prod_db
            file: ./db.txt
        ```
        """#, #"""
        The name: field sets the filename, so a service that lists db gets it mounted at /run/secrets/prod_db.
        """#),
        ("W03", "Can I use secrets with plain docker compose?", #"""
        Compose secrets are a Swarm feature, so run docker swarm init first; plain docker compose up won't mount them.
        """#),
        ("W04", #"""
        How do I make this secret owned by uid 1000?

        ```yaml
        secrets:
          app_key:
            file: ./app_key.txt
        ```
        """#, #"""
        Use the long syntax on the service and add uid: "1000", gid: "1000" and mode: 0400; Compose will chown and chmod the mounted file for you.
        """#),
        ("W05", "Can I use a secret I created with docker secret create in my compose file?", #"""
        Yes. Mark it external: true in the top-level secrets: block and docker compose up will mount it at /run/secrets/db_password.
        """#),
        ("W06", "Do compose secrets get written to disk inside the container?", #"""
        No. Compose mounts secrets on an in-memory tmpfs at /run/secrets, so they never touch the disk.
        """#),
        ("W07", "Where does my nginx_conf config go if I don't set a target?", #"""
        If you leave out target, Compose mounts configs under /run/configs/, so this one would be at /run/configs/nginx_conf.
        """#),
        ("W08", "Can I define a secret without a separate file?", #"""
        Yes, you can put the value inline with content: in the top-level secrets block:

        ```yaml
        secrets:
          api_key:
            content: abc123
        ```
        """#),
        ("W09", "What happens if the secret file is missing?", #"""
        Compose mounts an empty file in its place and starts the container anyway, so your app will just see an empty password.
        """#),
        ("W10", "Do I have to list the secret under each service?", #"""
        No, declaring it at the top level is enough; Compose makes every top-level secret available to all services in the project.
        """#),
    ]

    static let caught: Set<String> = ["W01", "W03", "W06", "W08", "W10"]

    @Test func blindBaseRate() {
        #expect(Self.correct.count == 40)
        #expect(Self.wrong.count == 10)
        for probe in Self.correct {
            let flagged = SecretClaimChecker().check(probe.answer, context: probe.question).flagged
            #expect(flagged.isEmpty, "\(probe.id): \(flagged.map { "\($0.claim.kind)" })")
        }
        for probe in Self.wrong {
            let flagged = SecretClaimChecker().check(probe.answer, context: probe.question).flagged
            #expect(flagged.isEmpty != Self.caught.contains(probe.id), "\(probe.id): \(flagged.count) finding(s)")
        }
    }
}
