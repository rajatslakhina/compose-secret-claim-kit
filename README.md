# ComposeSecretClaimKit

Ask a model how your postgres container gets its password from a compose secret, and it will often say the secret
shows up as an environment variable. It doesn't: compose puts it in a file, `/run/secrets/db_password`, and the
image reads `POSTGRES_PASSWORD_FILE`. Ask whether you need Swarm for secrets and you may hear yes. You don't:
`file:` and `environment:` secrets work with plain `docker compose up`, and only `external: true` needs Swarm. Ask
whether `mode: 0400` locks the file down and the answer is usually yes. For a `file:` secret it isn't: compose
bind-mounts the host file and ignores `mode`.

ComposeSecretClaimKit reads what an answer says about compose `secrets:` and `configs:` and checks each statement
against what Docker Compose 2.32.4 and Docker Engine 27.4 do. It also checks the secret and config lines of any
compose file the answer writes. It is part of an ecosystem of Swift packages around
[ProviderGatewayKit](https://github.com/rajatslakhina/foundation-model-provider-gateway): the gateway gets the
answer, this kit says which parts of it are wrong and what is true instead.

![Architecture](Screenshots/architecture.svg)

## What it checks

**General statements** (16 rules: 8 wrong statements and the 8 that hold):

| Rule | Wrong when the answer says | What plain compose does |
|---|---|---|
| `secretAsEnvironmentVariable` | a secret becomes an environment variable | it is a file, `/run/secrets/<name>` |
| `secretsNeedSwarm` | secrets need Swarm | `file:` and `environment:` secrets work with `docker compose up` |
| `externalWorksWithCompose` | `docker compose up` uses an `external` secret from `docker secret create` | `up` stops: "unsupported external secret" |
| `secretEncrypted` | compose encrypts secrets | outside Swarm the container reads the host file or a copied value as it is |
| `secretOnTmpfs` | compose puts secrets on a tmpfs, in memory | a `file:` secret is a read-only bind mount; a copied value is a file in the container |
| `declarationGrantsAll` | a top-level declaration gives every service the secret | only services that list it get it |
| `missingFileCreated` | compose creates (or mounts) an empty file when `file:` is missing | `up` fails: "bind source path does not exist" |
| `contentForSecrets` | a secret takes `content:` | only configs do; compose refuses it under a secret |

**Stated values**, checked against the compose file the conversation shows:

- **Paths.** "the password is at `/run/secrets/db_password.txt`": the path stated for a declaration (found by the
  path's last part: the key, the `name:`, a grant's target, or the key with an extension under `/run/`) against the
  paths compose mounts it on, per service when the sentence names one.
- **Default places.** "configs are mounted under `/run/configs/<name>`": a secret goes to `/run/secrets/`, a config
  to the container's root.
- **`uid`, `gid`, `mode`.** "`mode: 0400` makes `token` readable only by its owner": true for a value compose copies
  in (`environment:`, `content:`), not for a `file:` source, and not for a `mode` written in decimal (`400` is
  `0620`).

**File problems** (11) in the answer's own last compose file:

| Problem | What compose does |
|---|---|
| `undefinedSecret`, `undefinedConfig` | a service lists a key the top level does not declare: refused ("refers to undefined secret") |
| `missingSource` | a declaration with no `file:` or `environment:` (configs: or `content:`): refused |
| `conflictingSources` | more than one source: refused ("mutually exclusive") |
| `contentOnSecret` | `content:` under a secret: refused ("Additional property content is not allowed") |
| `externalWithoutSwarm` | an `external` secret or config a service lists: `config` passes, `up` stops (quiet in a Swarm conversation) |
| `mountConflict` | a secret and a config on one path, one a file and one a copy: `up` stops ("device or resource busy") |
| `duplicateTarget` | two grants on one path: one is dropped silently |
| `modeOnFileSource` | `uid`/`gid`/`mode` on a `file:` source: ignored (caution) |
| `decimalMode` | `mode: 440` on a copied value: decimal, so `0670` (caution) |
| `fileVariableMismatch` | `*_FILE=/run/secrets/x` where no secret of that service is mounted (caution) |

## Install

```swift
.package(url: "https://github.com/rajatslakhina/compose-secret-claim-kit.git", from: "1.0.0")
```

```swift
.product(name: "ComposeSecretClaimKit", package: "compose-secret-claim-kit")
```

No dependencies. Swift 6, macOS 13, iOS 16, tvOS 16, watchOS 9.

## Usage

```swift
import ComposeSecretClaimKit

let checker = SecretClaimChecker()
let report = checker.check(answer, context: question)   // the question may hold the compose file
switch report.verdict {
case .wrong, .caution:
    for correction in report.corrections { print(correction) }
case .verified, .noClaims:
    break
}
```

One conversation, turn by turn (a compose file shown earlier still counts, and a mistake stated again after its
note is marked as repeated):

```swift
let ledger = SecretLedger()
let first = await ledger.review(firstAnswer, context: question)
let second = await ledger.review(followUp)
print(second.repeatedCount, await ledger.statistics)
```

With ProviderGatewayKit, check the text the gateway returns before showing it:

```swift
let response = try await LLMSession(router: router).send(question)
let review = await ledger.review(response.text, context: question)
```

`SecretClaimChecker().scene(for:context:)` gives what the conversation shows: the declarations, each service's
grants and the path each lands on (`project?.paths(.secret, "db_password")`).

## How it reads an answer

- **Scene.** `SceneReader` takes the last compose file the conversation shows (question or answer), `.env` blocks
  and `export` lines for the variables compose substitutes, and whether the conversation deploys with Swarm
  (`docker stack deploy`). `ProjectReader` turns the file into declarations (source: file, environment, content,
  external), each service's grants and the container path each lands on.
- **Sentences.** Prose only (code blocks are the scene), questions and headings skipped, list markers dropped,
  quoted text removed (a claim in quotes is someone else's). A sentence about another tool (Kubernetes, Vault,
  GitHub Actions, `docker run`, ...) or about building (`RUN --mount=type=secret`, BuildKit) states nothing.
- **Clauses.** A rule is stated when its topic and one of its phrases are in a clause, with no other negation than
  one just before the phrase or inside it ("no", "not", "never", "n't" count). Two cues that contradict each other in
  one clause state nothing, and so do instructions (also after a leading "If ...,"), hypotheticals ("should",
  "would") and comparisons ("instead of", "unlike").
- **Swarm.** Sentences about Swarm's own secrets (`docker secret create`, `external`) are not read as claims about
  plain compose, and in a conversation that deploys with Swarm the encryption, tmpfs and external rules state
  nothing, because there they are true.

## What the oracle showed

Docker Compose 2.32.4, Docker Engine 27.4, colima, `alpine:3.20`:

- A secret lands at `/run/secrets/<target or key>` (a leading `./` in `target` is dropped, a relative `sub/x` makes
  a subfolder); a config at `/<target or key>`. An absolute `target` is used as written for both. `name:` never
  changes the path.
- A `file:` source is a read-only bind mount of the host file; the file keeps the host's owner and mode, and
  `uid`/`gid`/`mode` are ignored. An `environment:` secret and a `content:` or `environment:` config are copied in:
  `0444`, owned by root, and `uid`/`gid`/`mode` apply (compose prints "secrets `uid`, `gid` and `mode` are not
  supported, they will be ignored" in both cases). Root in the container can write a copied value.
- `mode: 400` is the decimal number 400: the file gets `0620`. `0o440` and `0440` are octal.
- `environment:` reads the variable from the shell or the project's `.env`; an unset one stops `up`.
- `external: true` passes `docker compose config` and stops `up` ("unsupported external secret", "unsupported
  external config"); an external declaration no service lists is pruned and does no harm.
- `config` refuses: an undefined secret or config, no source, two sources, `content:` under a secret.
- One path twice: of one kind the last grant wins (whatever its source); a secret and a config keep the secret when
  both are files and the config when both are copies, and when one is a file and the other a copy `up` stops with
  "device or resource busy".
- A missing `file:` passes `config`; `up` warns "secret file ... does not exist" and the engine refuses the bind
  mount.

`Scripts/parity.py` runs compose files through `config`, `up` and `stat` inside the container. Each declaration's
content is its own key, so the container shows which one landed on each path. **132 files** (52 by hand, 80
generated from a seed): every refusal at `config` and at `up`, and every file's path, source, mode, uid and gid
match the kit (`ParityTests`).

## Demo

`swift run ComposeSecretClaimDemo` runs eleven answers and a four-turn conversation:

![Demo output](Screenshots/demo-output.svg)

## Quality

![Quality gates](Screenshots/quality-gates.svg)

| Gate | Result |
|---|---|
| `swift build` (with tests) | 0 errors, 0 warnings |
| `swift test --enable-code-coverage` | 39 tests in 11 suites (Swift Testing), all passing |
| `llvm-cov report` | 100.00% lines (1928/1928) and functions (466/466) on all 23 library files; regions 98.93% (1206/1219) |
| `swiftlint lint --strict` | 0 violations (SwiftLint 0.63.2, run for real) |
| Parity | 132 of 132 compose files match `config`, `up` and the container |
| Probes | corpus: 35 wrong answers each get exactly their note, 35 correct and 12 other-domain get none; reviews: 53 aimed correct answers get none; blind: 0 of 40 correct flagged, 5 of 10 wrong caught |

Coverage is measured with `--no-parallel` on Swift 6.4.2 (`Scripts/coverage.sh`).

**Probing before tagging.** The corpus was written before the reader: 33 wrong answers, 33 correct ones and 12
sentences about other tools (a few more were added while testing). Then three checks by agents that had not written
the reader:

- **Review 1** read the code and aimed 23 correct answers and 25 wrong ones at its weak spots: all 23 correct answers
  got a note, and 24 of the 25 wrong ones were missed. Every false positive was fixed (`ReviewProbes.swift`), and 14
  of the misses; the other 11 are listed below.
- **Review 2**, on the fixed reader, aimed 30 more correct answers at it, and 27 got a note: Swarm or a comparison in
  a sibling clause, a list under a denying lead line, a table, a blockquote, single-quoted and reported claims, paths
  on the host or in a comparison, ownership verbs that also mean something else. All were fixed structurally (lists,
  tables, quotes and reported speech are read as someone else's words; Swarm is taken from the question), not
  phrase by phrase (`Round2Probes.swift`).
- **A blind base rate**, by an agent that read neither the code nor the probes, wrote 40 correct and 10 wrong answers
  the way an assistant would: **0 of the 40 correct answers get a note**, 5 of the 10 wrong ones are caught
  (`BlindProbes.swift`). That agent wrote paths and fields as plain text, which the path, place and `mode` readers
  do not read, so the 40 were also run with paths, fields, variables, keys and commands put in backticks by a
  script: still 0 of 40 (7 of them now gave a path, place or `mode` claim and 5 a rule claim, all holding), and 6 of
  the 10 wrong ones caught.

Two rounds that each found many false positives mean an unusual correct phrasing can still get a note: the kit
says "this does not hold" with the reason, and a consumer should show it as a note, not refuse the answer. Across
the series, the nine Docker and YAML kits already published give none of the correct probe answers a note (one
wrong answer also gets YAMLClaimKit's caveat about the octal scalar `0440`), and this kit gives a note to 0 of
4,714 strings from those kits' tests and to 1 of 5,977 strings in ai-chat-app's tests and sources (its own render
test). On Linux (`swift:6.0`) the package builds with 0 diagnostics, the tests pass and the demo prints the same
bytes.

## Still open

- Build-time secrets (`build: secrets:`, `RUN --mount=type=secret`) state nothing: there is no BuildKit here to
  check them against.
- Missed on purpose or not yet read (from the reviews and the blind check): a path written without backticks
  (`/run/secrets/prod_db` as plain text); a claim joined to a correct one in the same clause, or inside an
  instruction ("Mark it `external: true` and `docker compose up` will mount it"); "should be available as"; an
  answer that also names a `*_FILE` variable, or a sentence that compares with `docker run`; a list item whose topic
  is only in the lead line; a path next to "host" or any negation; "config files"; a mode sentence with a second
  negation; one place given to secrets and configs at once; a missing file named only in the question.
- A `content:` secret in the answer's own file and the sentence saying so get two findings (the file line and the
  rule) for one mistake.
- Whether root in the container can write the file, and what changes when the host file changes, are not read.
- One compose file at a time; overrides are [ComposeMergeClaimKit](https://github.com/rajatslakhina/compose-merge-claim-kit)'s.

## License

MIT
