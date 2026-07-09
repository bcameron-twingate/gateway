# CLAUDE.md — Twingate Gateway Fork (Enhancements)

## What This Project Is

A fork of [Twingate/gateway](https://github.com/Twingate/gateway) — the zero-trust L7 access
gateway (Kubernetes API, SSH, HTTP) — carrying a set of targeted, **opt-in** enhancements built
for testing and upstream feedback: an SSH access-policy engine with identity→OS-user mapping and
command controls, JIT host-user provisioning, a reliable versioned session-recording envelope and
sink, TLS leaf-certificate lifecycle automation, config validation/hot-reload, native log sinks,
and health endpoints.

Every enhancement is developed on its own feature branch based on upstream `master`, behind an
optional config section, so each branch is independently reviewable and PR-able back to upstream.
The fork's `master` is the integration branch deployed to the `twindemobc` demo environment.

- **License:** MPL-2.0 (upstream's license — all modified files stay MPL-2.0, headers required)
- **Language:** Go 1.26.4 (`.tool-versions`, asdf)
- **Lint:** golangci-lint v2.11.1 · **Test:** testify, helm-unittest · **Build:** goreleaser

## Fork Non-Negotiables

1. **Everything opt-in.** Every new capability lives behind an optional, pointer-typed config
   section (e.g. `*AccessConfig`), following upstream's existing pattern. A nil section = stock
   upstream behavior, byte-for-byte. A fork binary with an unchanged `config.yaml` must behave
   identically to upstream.
2. **Minimal diff to upstream files.** New code goes in new files/packages wherever possible.
   No drive-by refactors, renames, or formatting churn in upstream files. Touch upstream files
   only at the narrow seams documented in `claudedocs/TECHNICAL_PLAN.md`.
3. **Branch discipline.** All feature branches base off upstream `master`, never off each other.
   Cross-feature integration happens only on fork `master`. Each session declares its target
   branch; verify you are on it before writing code, switching to (or creating from the correct
   base) the declared branch if needed — see Git Policy.
4. **MPL-2.0 headers** on every new file (linter-enforced).
5. **Git: all local commands allowed, publishing gated** (see Git Policy). Claude commits, switches
   branches, and rebases as sessions require; pushing/PRs need explicit user confirmation each time.
6. **Upstream conventions win.** Where this document and personal/stack defaults conflict with
   the upstream repo's established patterns, upstream patterns win.

## Session Start

At the start of every Claude Code session, use the `task-orchestrator` agent to:

1. Read this file for project rules and architecture
2. Read the current session file from `claudedocs/sessions/` (check `claudedocs/SESSIONS.md` overview table
   for the current session number, then open `claudedocs/sessions/NN-slug.md`)
3. Confirm the session's declared target branch matches the current branch (`git branch
   --show-current`); if it mismatches, switch to the declared branch — creating it from upstream
   `master` if it does not yet exist, per the Branch Model — after checking there is no uncommitted
   work to preserve first
4. Produce an execution plan before writing any code

**Find sessions:** `ls claudedocs/sessions/` or the overview table in `claudedocs/SESSIONS.md`

## Reference Documents

| Document | Purpose | When to Read |
|---|---|---|
| `claudedocs/SESSIONS.md` | Session overview table, session types, branch map | Session start (the map) |
| `claudedocs/sessions/NN-slug.md` | Current session tasks and acceptance criteria | Session start (current only) |
| `claudedocs/TECHNICAL_PLAN.md` | Feature specs, config schemas, upstream code map, envelope schema | On-demand for implementation details |

Do not load reference documents into context every turn — read them when needed.

## Branch Model

| Branch | Scope |
|---|---|
| `master` | Fork integration branch: tracks upstream `Twingate/gateway` `master` (manual rebase) + all feature branches merged. Deployed to twindemobc. |
| `feat/ssh-access-policy` | Policy engine, identity→OS-user resolution, T1/T2/T3 command controls, JIT user provisioning |
| `feat/recording` | Versioned recording envelope, bounded chunks, reliable at-least-once sink |
| `feat/tls-cert-lifecycle` | TLS leaf auto-management, loud startup validation |
| `feat/config-lifecycle` | `config validate` subcommand, `conf.d/`, hot reload, `/healthz` `/readyz` |
| `feat/log-sinks` | Native file/syslog/HTTP log sinks |

Upstream rebases are performed manually by the user; sessions never assume a rebase happened.

## Architecture (upstream, verified against master)

```text
main.go → cmd/start.go → proxy.NewProxy() → proxy.Start()
  ├─> connect.NewListener()      TLS 1.3 + protocol multiplexing (HTTP/SSH)
  │     connect.go               CONNECT + JWT (GAT) + Proof-of-Possession validation
  │     cert_reloader.go         hot-reloads TLS certs (verify coverage in Session 10)
  ├─> kuberneteshandler          K8s API proxy w/ impersonation headers, WebSocket exec
  ├─> sshhandler                 SSH proxy: CA-signed certs, channel forwarding
  │     proxy.go                 per-conn: downstream handshake → upstream dial
  │     config.go                downstream ServerConfig / upstream ClientConfig + cert mint
  │     request_handler.go       channel request proxying (exec/shell/subsystem parsing)
  ├─> webapphandler / httpproxy  HTTP resources
  ├─> sessionrecorder            asciicast v2 recorder → zap "gateway.audit" logger
  └─> metrics                    Prometheus :9090
```

**Connection identity flow (critical context for all SSH work):**

1. Client sends CONNECT with `Proxy-Authorization: Bearer <GAT JWT>` + PoP signature over TLS EKM
2. Gateway validates JWT via JWKS; GAT claims carry `User{ID, Username, Groups}`, `Device{ID}`,
   `Resource{ID, Type, Address}` — **identity and target are known before the SSH handshake**
3. `sshhandler/proxy.go` runs the downstream SSH handshake (`NoClientAuth: true` — all auth
   callbacks accept); the client's requested SSH username is available via
   `downstreamSSHConn.User()` and is **currently discarded**
4. `upstream.username` is set from `config.gatewayUsername`; `GetUpstreamConfig` mints a
   short-TTL SSH user certificate with `principals: [upstream.username]` and dials the address
   from the GAT

The access-policy engine inserts at step 3→4: resolve requested username against policy, feed the
result into the existing cert-minting path. See `claudedocs/TECHNICAL_PLAN.md` §4.

**Recording flow:** `sessionrecorder/recorder.go` — per-session asciicast recorder; each flush
re-prepends the header and emits one `"session recording"` log line with `asciicast_sequence_num`;
final flush logs `"session finished"`. The envelope work replaces this emission path behind an
opt-in config. See `claudedocs/TECHNICAL_PLAN.md` §6.

## Tech Stack

| Concern | Choice |
|---|---|
| **Language** | Go 1.26.4 (asdf via `.tool-versions`) |
| **CLI** | Cobra (`cmd/`) |
| **Logging** | zap (structured JSON) |
| **Config** | YAML via `internal/config`, `Validate()` on every struct, pointer-optional sections |
| **SSH** | `golang.org/x/crypto/ssh` |
| **JWT** | `github.com/golang-jwt/jwt` |
| **Metrics** | `prometheus/client_golang` |
| **Testing** | testify (assert/require/mock), table-driven; helm-unittest for charts |
| **Linting** | golangci-lint v2.11.1 (all linters except: cyclop, dupl, exhaustruct, funlen, varnamelen, wrapcheck) |
| **Build/Release** | Makefile, goreleaser, Docker buildx, svu + conventional commits |

## Commands

| Task | Command |
|---|---|
| Build | `make build` |
| Unit tests | `make test` |
| Integration tests (kind) | `make test-integration` |
| E2E tests (requires Caddy running) | `make test-e2e` |
| Helm tests | `make test-helm` |
| Lint Go | `make lint` |
| Lint Dockerfile | `make lint-dockerfile` |
| Lint Markdown | `make lint-markdown` |

**Before every session stop:** `make lint && make test` must pass clean. Run
`make test-integration` when the session touched connection handling, and `make lint-markdown`
when docs changed.

**Local validation on this host (no native Go toolchain — Docker only).** `make` and the Go
toolchain are not installed; validation runs through containers via `.claude/scripts/validate.sh`
(`test` = `go build` + `go test -race` in `golang:1.26.4`; `lint` = `golangci-lint v2.11.1`). The
Windows working tree is checked out CRLF (`core.autocrlf=true`, no `.gitattributes`), which
gofmt/gci flag as a formatting error; the wrapper lints an LF-normalized copy so results match
CI's Linux (LF) checkout. Never treat those CRLF-only gci findings as real code issues.

## Git Policy

**Claude Code may run any git command it needs to manage the local repository — except commands
that publish to a remote.** Local operations are authorized without asking: `git status`,
`git add`, `git commit`, `git checkout` / `git switch` (including creating branches),
`git branch`, `git rebase`, `git merge`, `git stash`, `git reset`, `git cherry-pick`,
`git fetch`, `git pull`, `git tag` (local), etc. Use them as needed to keep work committed and to
move between the feature branches as sessions require.

**Publish operations require explicit user confirmation each time** — never run them autonomously:
`git push` (including `--force` / `--force-with-lease`), `git push --tags`, deleting or pushing to
remote branches, or opening PRs (`gh pr create`). When work is ready to publish, propose the exact
command and wait for the user to approve it.

**At every session boundary, commit the session's work** on the current feature branch with a
conventional-commit message (upstream uses svu + conventional commits: `feat:`, `fix:`, `chore:`,
`docs:`, `test:`, `refactor:`, `ci:`). Run `make lint && make test` (via `.claude/scripts/validate.sh`
on this host) before committing. Then tell the user what was committed and, if the work is ready to
go out, propose the push command for their approval.

**Guardrails that still hold:** respect the Branch Model — feature branches base off upstream
`master`, never off each other (§ Branch Model); create a feature branch from the right base rather
than committing stacked work onto the wrong one. Merges into fork `master` and upstream rebases are
fine to perform locally when a session calls for them, but confirm with the user before a merge to
`master` or a history-rewriting rebase of shared history, and always before publishing. This
overrides the upstream repo's "Before Committing" / "PR Creation" AI guidance for local work; the
checks still run before every commit.

## Code Style & Conventions (upstream house rules)

- Internal packages only (`internal/` not importable); package names lowercase singular
  (`accesspolicy`, not `accesspolicies`)
- Interfaces defined in consumer packages; dependency injection via constructors (`NewXxx()`)
- Sentinel errors (`var ErrRequired = errors.New(...)`) + wrapping (`fmt.Errorf("context: %w", err)`)
- Config: `Validate()` methods on all config structs; defaults in `newDefaultConfig()`; pointer
  types for optional sections (`*AccessConfig`)
- Tests: table-driven with testify. `assert` for checks that can continue; `require` only for
  preconditions where continuing is meaningless; `testify/mock` for mocks
- Import ordering via gci; MPL-2.0 copyright header on every file
- Doc comments on all exported types and functions
- Never bypass auth, token validation, or cert verification — auth/authz changes get flagged for
  the review session's security pass

## Key Design Rules (Non-Negotiable)

1. Nil config section = stock upstream behavior (see Fork Non-Negotiables #1)
2. New logic in new packages: `internal/accesspolicy`, `internal/provisioner`,
   `internal/recordingsink`, `internal/logsink` — upstream files touched only at documented seams
3. Policy evaluation is in-process only — GAT claims carry everything; no control-plane calls
   from the policy engine
4. First-match-wins policy ordering; unmapped requested username falls back to `defaultOsUser`
   with an audit event; `strictUserMatch: true` rejects instead
5. Interactive command enforcement is a guardrail, not a jail — T2 audit events are the reliable
   layer; T3 detect-and-kill is opt-in experimental and documented as best-effort
6. JIT provisioning defaults to `keep` mode; `drop` requires deterministic UIDs + the
   reconciliation sweep; provisioning admin account is sudoers-pattern-locked, never full root
7. Recording envelope chunks are bounded (≤16 KB), newline-terminated, header-once,
   schema-versioned; the legacy emission path remains the default
8. The recording sink is at-least-once with a durable local spool — recordings never share fate
   with best-effort stdout logging when the sink is enabled
9. Every predictable misconfiguration fails loudly at the earliest possible point
   (startup > first connection > silent)
10. Secrets never logged: GAT tokens, private keys, cert material, recorded input

## Agent & Plugin Routing

Plugin agents take priority over custom agents when their domain matches. No Go-specific plugin
is installed; general backend agents cover Go work.

| Task | Agent/Plugin |
|---|---|
| Go implementation, service architecture | `backend-architect` plugin |
| TDD, test-first development | `tdd-orchestrator` plugin |
| Test suites (table-driven, mocks) | `test-automator` plugin |
| Debugging, runtime errors | `debugger` plugin |
| Error diagnosis | `error-detective` plugin |
| Architecture review | `architect-review` plugin |
| Code quality, refactoring | `code-reviewer` plugin |
| Security audit (auth/authz/cert changes) | `security-auditor` plugin |
| Threat modeling (provisioning, T3) | `threat-modeling-expert` plugin |
| Performance | `performance-engineer` plugin |
| Observability, metrics | `observability-engineer` plugin |
| Kubernetes (kind, Helm chart) | `kubernetes-architect` plugin |
| CI/CD workflows | `deployment-engineer` plugin |
| Dockerfile changes | `docker-engineer` custom |
| TLS, SNI, proxies | `networking-engineer` custom |
| HTTP sink client, retry/backoff | `rest-api-engineer` custom |
| README, docs, changelogs | `docs-writer` custom |
| Session planning, task breakdown | `task-orchestrator` custom |
| Project spec docs | `project-architect` custom |

## Agent Callout Format

**Orchestrator — when assigning tasks:**

```text
📋 task-orchestrator → Assigning Session N tasks:
  • [agent-name]  : [task description]
  ([agent-a] and [agent-b] can run in parallel; [agent-c] waits for [agent-a])
```

**Each agent — when starting:** `🔧 [agent-name] → Starting: [brief task description]`
**Each agent — when finishing:** `✅ [agent-name] → Done: [what was produced] ([file paths])`
**Each agent — if blocked:** `⚠️ [agent-name] → Blocked: [reason]. Waiting on: [dependency].`

## CI/CD Local Validation Rule

Whenever a GitHub Actions workflow is created or modified that runs lint or tests — run those
exact commands locally first and resolve all failures before the workflow is committed. The
upstream CI (`.github/workflows/ci.yaml`) runs lint → unit → integration (kind) → helm → e2e; do
not modify it except where a session explicitly says so.

## Testing Tiers

- **Unit** (`./internal/...`): table-driven testify; every new package ships with unit tests in
  the same session. Policy engine, pattern matching, envelope encoding, and provisioner logic
  must be unit-testable without a live gateway (interfaces + mocks).
- **Integration** (`./test/integration/...`): kind cluster; run when connection paths change.
- **E2E** (`./test/e2e/...`): Caddy prerequisite; run in review sessions.
- **Live validation** (manual, user-driven): twindemobc — IDFW gateway VM + two Ubuntu LXC SSH
  endpoints + Gatorcast as the live recording consumer. K8s-surface validation is gated on
  twindemobc Phase 4 (k3s). Sessions produce a "twindemobc validation checklist" for the user
  instead of attempting live tests themselves.
