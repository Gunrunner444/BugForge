# Security and Capability Matrix

This matrix replaces historical phase-completion claims with an evidence-backed assessment of BugForge as of Audit Release 1 (`audit/bugforge-release-1`).

## Status Definitions

- **Unit-tested:** Exercised deterministically in-process with isolated fixtures or mocks.
- **Integration-tested:** Exercised end-to-end against real local infrastructure (PostgreSQL 16.2, Docker Engine, Chromium Playwright, or real `forge`/`solc` binaries).
- **Mock-tested only:** Verified exclusively against mocked HTTP/process doubles; real external service/model behavior not observed in this audit.
- **Partially implemented / constrained:** Core mechanism works within documented boundaries; explicit residual gaps remain.
- **Unavailable (local environment):** Optional external binary, container image, or service not installed or not configured in this audit environment.
- **Experimental / historical:** Present in the repository from prior development phases; not certified for unsupervised or live production use.

## Core Security & Policy Controls

| Capability | Classification | Observed Evidence | Constraints / Non-Claims |
|---|---|---|---|
| Evidence provenance & HMAC-signed `ServerObservation` lifecycle (`domain/trusted_evidence.py`, `domain/lifecycle_policy.py`, `services/finding_lifecycle.py`) | **Unit-tested & Integration-tested** | Full suite + PostgreSQL 16.2 concurrent writer tests (`test_phase23`, `test_phase25`, `test_audit_controls.py`); 89.3% branch coverage on `lifecycle_policy.py`, 81.2% on `finding_lifecycle.py`, 71.4% on `trusted_evidence.py` | Durable signatures across restarts/workers require an explicit configured `SECRET_KEY`; key rotation degrades prior signatures to untrusted |
| Operator token authentication (`security_testing/operator_auth.py`) | **Unit-tested & Integration-tested** | 100% branch coverage (`12/12`); enforced on `bounty_campaign`, `hackerone` mutating/intent/attachment routes, `security_agent`, `security_testing` approvals, and non-mock `POST /api/v1/ai/test` | Local debugging/workbench CRUD routes (`projects`, `analyses`, `autonomous`, `discovery`, `repair`, `reproduction`) remain unauthenticated and rely on loopback binding |
| Scope enforcement & DNS pinning (`security_testing/scope_guard.py`, `dns.py`, `http_client.py`) | **Unit-tested & Integration-tested (loopback lab)** | `test_phase3` (including redirect re-authorization & Burp replay denial), `83.7%` branch coverage on `scope_guard.py` | Live HTTPS hostname resolution retains a documented DNS-to-connect TOCTOU window; no live third-party targets tested |
| Shared outbound HTTP admission (`alembic 029`, `security_testing/shared_rate.py`) | **Integration-tested (SQLite & PostgreSQL 16.2)** | 12/12 SQLite + 2/2 PG 16.2 contention, restart, and mixed-worker tests passing; fails closed on missing schema/seed | Applies to `GatedHttpClient` only; `SafetyController.in_flight` is per-process; AI/GitHub/HackerOne/CLI scanners use separate transports |
| Human approval & revocation gates (`security_testing/approvals.py`, `engine.py`, `http_client.py`) | **Unit-tested** | Verified expiration, revocation before/during admission, `fuzzer_redirect` enforcement, live `snapshot()`, and AI-operator rejection | `HumanApprovalGate` for `SecurityTestEngine` is in-memory per session (HackerOne approvals persist in SQL) |
| Deployment secret & credential validation (`core/config.py`) | **Unit-tested** | 83.3% branch coverage; rejects weak/example `SECRET_KEY` and PostgreSQL passwords outside `development`; ephemeral dev key per process | Operators must provision dedicated secrets in staging/production |
| Generic Docker test sandbox (`execution/docker_executor.py`, `artifacts.py`, `ExecutorFactory`) | **Integration-tested (live Docker)** | 12/12 `test_sandbox_release.py` passing against `bugforge-audit-ci:fixture` (UID 10001) and `python:3.12-slim`: RO root/repo, `--network none`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit 128`, `--pull=never`, 2 MiB stream cap, `O_NOFOLLOW` artifact cap, timeout/cancel container removal | Optional fork mode (`allow_network=True`) uses `--network bridge` without destination filtering; `/bugforge-output` bind mount has no runtime disk quota; default Docker seccomp/AppArmor only |
| Local host test executor (`execution/local_executor.py`) | **Unit-tested** | Explicitly opt-in only (never selected by `ExecutorFactory.create()`); enforces minimal runtime env, 2 MiB stream cap, `collect_output_artifacts`, and kill on cancel | Provides **no OS/filesystem/network sandbox**; trusted development fixtures only |

## Solidity & Polyglot Analysis Capabilities

| Capability | Classification | Observed Evidence | Constraints / Non-Claims |
|---|---|---|---|
| Solidity static analysis, semantic IR, CFG, DeFi/protocol graphs (`parsing/solidity_*.py`, `discovery/bounty/`) | **Unit-tested** | Extensive Phase 27–59 unit tests passing when Tree-sitter grammar cache is present | `tree-sitter-language-pack==1.28.0` requires cached or downloadable grammars (offline cache miss degrades to `PROFILE_FALLBACK`); static analysis produces hypotheses only, never verified findings |
| Solidity unbound diagnostic classification & verification abstention (`parsing/solidity_verification.py`, `audit/release-1/evaluation/classification.py`) | **Integration-tested (real `forge 1.8.3` + `solc 0.8.28`)** | 8/8 unbound diagnostic matches, 0/8 promoted, 8/8 reproduced across 2 fresh runs ([public-classification.json](evidence/public-classification.json)) | Public regression only; no independent sealed evaluation has been run (D10) |
| Solidity closed-loop local stateful execution (`discovery/bounty/stateful.py`) | **Unit-tested; CI integration-configured (`Unavailable` locally without PATH `solc`)** | Server-owned offline/no-FFI `foundry.toml`, cheatcode blocklist, minimal env, source hash binding; 37 tests skipped locally because `solc` is not on default PATH | Executes `forge`/`solc` as **host subprocesses** (not Docker); CI `stateful-integration` job runs with checksum-verified `solc 0.8.28` + `0.8.15` + Foundry `v1.8.5` |
| Pinned Compound Comet integration (`test_phase58`, `test_phase59`) | **Unavailable locally; CI integration-configured** | 2 tests skipped locally (`BUGFORGE_COMET_ROOT` absent); configured in CI `compound-integration` | Local property observation only; does not validate live on-chain deployments |
| Optional external Solidity/polyglot tools (`slither`, `echidna`, `medusa`, `halmos`, `wake`, `ityfuzz`, `go-test`, `cargo-test`) | **Mock-tested / Unavailable locally** | Missing tools report `UNAVAILABLE` without fabricating results; `ityfuzz` and `runtime` require local Docker images | `external.py` and `runtimes.py` run host subprocesses in `repo_root` when invoked directly; must not be exposed to untrusted repos without containerization |
| Python & polyglot static analysis (`analyzers/`, `adapters/languages/`) | **Unit-tested** | CPython AST for Python; Tree-sitter for JS/TS/Go/Rust/Java/Ruby/C/C++/PHP/Kotlin/Swift/C#/Shell; detection-only for R/Scala/Dart/Lua/Elixir | Tree-sitter languages depend on grammar cache availability (E7) |

## AI Providers, Integrations, Persistence & UI

| Capability | Classification | Observed Evidence | Constraints / Non-Claims |
|---|---|---|---|
| Mock AI provider (`ai/mock_provider.py`) | **Unit-tested** | Deterministic offline responses; default `AI_PROVIDER=mock` | For development/testing only |
| OpenAI, Anthropic, Ollama/Local, MLX AI providers (`ai/*.py`) | **Mock-tested only** | Mocked HTTP error, malformed JSON, credential redaction, and `follow_redirects=False` tests passing; live MLX tests skipped (2x) | No live paid API or local MLX server calls executed; AI outputs remain strictly advisory |
| Database schema & migrations (`alembic/versions/001..029`) | **Integration-tested (PostgreSQL 16.2)** | Full upgrade -> downgrade to 015 -> upgrade to head -> `alembic check` passed cleanly on disposable PostgreSQL 16.2 | SQLite cannot execute historical `ALTER` migrations (008); tests use `Base.metadata.create_all` on SQLite |
| Readiness & health endpoints (`/health`, `/ready`) | **Unit-tested & Integration-tested (browser mocked)** | `/health` liveness + `/ready` DB probe (200/503) + tool PATH presence | Tool PATH presence does not guarantee Docker daemon availability or container confinement |
| Next.js Console & Readiness UI (`frontend/`) | **Integration-tested (Playwright Chromium + Docker ARM64/AMD64)** | 6/6 Chromium tests, type-check, lint, standalone build, and container smoke tests passing ([frontend-validation.md](frontend-validation.md)) | Browser tests use mocked API routes; screens outside `/`, `/readiness`, `/projects`, and `/ai` were not browser-tested |
| GitHub & HackerOne integrations (`services/github_service.py`, `adapters/hackerone/`) | **Mock-tested / Unit-tested only** | Dry-run, payload hash binding, duplicate intent checks, and operator auth unit-tested | **No live GitHub pushes, PRs, or HackerOne API submissions were performed** |
| Autonomous discovery & in-process background tasks (`services/autonomous_service.py`, `workers/job_runner.py`) | **Unit-tested / Partially implemented** | Safe `git clone` flags and timeout/cancel cleanup hardened | Uses in-process FastAPI `BackgroundTasks`; interrupted jobs have no durable worker claim/recovery queue |
| Cursor stdio MCP bridge (`tools/bugforge_mcp_server.py`, `cursor_control/mcp_server.py`) | **Unit-tested** | 38 MCP tools verified against loopback/mocked API client | Loopback operator interface only |
