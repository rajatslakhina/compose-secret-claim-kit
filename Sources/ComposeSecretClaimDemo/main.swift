import ComposeSecretClaimKit

/// Runs answers about compose secrets and configs through the checker and prints what each one came to.
struct Scenario {
    let title: String
    let question: String
    let answer: String
}

let dbFile = """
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

let appFile = """
```yaml
services:
  web:
    image: nginx:1.27
    user: "101"
    configs:
      - source: nginx_conf
        target: /etc/nginx/conf.d/default.conf
      - site_banner
    secrets:
      - source: api_key
        target: api.key
        mode: 0400
      - source: tls_key
        mode: 0400
configs:
  nginx_conf:
    file: ./nginx.conf
  site_banner:
    content: "Welcome"
secrets:
  api_key:
    environment: API_KEY
  tls_key:
    file: ./tls.key
```
"""

let scenarios = [
    Scenario(title: "Secret as a variable", question: "How does postgres get the password?\n\n" + dbFile,
             answer: "Compose exposes the secret as an environment variable named `DB_PASSWORD` inside the container."),
    Scenario(title: "The fix", question: "How does postgres get the password?\n\n" + dbFile,
             answer: "Compose mounts the secret as a file at `/run/secrets/db_password`, and the image reads it "
                + "through `POSTGRES_PASSWORD_FILE`."),
    Scenario(title: "Swarm", question: "Can I use secrets without Swarm?",
             answer: "Docker Compose secrets only work in Swarm mode, so run `docker swarm init` first."),
    Scenario(title: "External secret", question: "Can compose use a secret I made with docker secret create?",
             answer: "With `external: true`, `docker compose up` reads the secret you made with "
                + "`docker secret create`."),
    Scenario(title: "Paths", question: "Where do these land?\n\n" + appFile,
             answer: "The banner config is mounted at `/run/configs/site_banner`, and the API key is at "
                + "`/run/secrets/api.key`."),
    Scenario(title: "Default place", question: "Where does compose put configs?",
             answer: "Configs land at the container root, at `/<name>`, unless you set `target`."),
    Scenario(title: "Mode on a file", question: "Is the TLS key private?\n\n" + appFile,
             answer: "Yes: `mode: 0400` makes `tls_key` readable only by its owner."),
    Scenario(title: "Mode on a copy", question: "Is the API key private?\n\n" + appFile,
             answer: "`mode: 0400` applies to `api_key`, because compose copies a value from `environment:`."),
    Scenario(title: "Encryption", question: "Are compose secrets safe on disk?",
             answer: "Compose secrets are encrypted at rest on the host."),
    Scenario(title: "Swarm stays quiet", question: "Are Swarm secrets encrypted?",
             answer: "In Swarm, secrets are encrypted at rest in the Raft log and mounted on a tmpfs."),
    Scenario(title: "A broken file", question: "Fix my compose file.", answer: """
    Here is the fixed file:

    ```yaml
    services:
      db:
        image: postgres:18
        environment:
          POSTGRES_PASSWORD_FILE: /run/secrets/postgres_password
        secrets:
          - db_password
      api:
        image: myorg/api:2
        secrets:
          - api_key
    secrets:
      db_password:
        file: ./db_password.txt
      api_key:
        content: "abc123"
    ```
    """)
]

let checker = SecretClaimChecker()
print("ComposeSecretClaimKit demo: plain `docker compose` (Compose 2.32.4), not Swarm")
print(String(repeating: "=", count: 72))
for (index, scenario) in scenarios.enumerated() {
    let report = checker.check(scenario.answer, context: scenario.question)
    print("\(index + 1). \(scenario.title) -> \(report.summary)")
    for finding in report.flagged {
        print("   - \(finding.severity == .wrong ? "wrong" : "caution"): \(finding.correction ?? "")")
    }
}

print(String(repeating: "=", count: 72))
print("Ledger: one conversation, a mistake repeated after its note")
let ledger = SecretLedger()
let turns = [
    "Here is the file.\n\n" + dbFile,
    "Inside the container the password is at `/run/secrets/db_password.txt`.",
    "Compose does not create a missing secret file.",
    "Again: the password is at `/run/secrets/db_password.txt` inside the container."
]
for (index, turn) in turns.enumerated() {
    let report = await ledger.review(turn)
    print("turn \(index + 1): \(report.summary), repeated \(report.repeatedCount)")
}
let statistics = await ledger.statistics
print("totals: \(statistics.reviews) reviews, \(statistics.claims) claims, \(statistics.flagged) flagged, "
    + "\(statistics.repeated) repeated")
