# Changelog

All notable changes to ScopeGate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0-beta.1] - 2026-12-23

### Added

- ScopeGate Rust workspace: gateway, core, broker, store, mcp-pool, mcp-front, cli crates
- Least-privilege MCP gateway with signed Biscuit token verification, typed policy rules, taint checks, approvals, credential broker, and hash-chained audit
- Operator CLI `scopegatectl` with one-shot commands and ratatui TUI
- Vite + React + TypeScript dashboard
- Python and TypeScript SDKs
- Docker images and preview Compose (SQLite default; `--profile s2` experimental Postgres/Redis)
- Cedar single MCP policy decision source with built-in starter safe-surface pack (`initialize`, `ping`, `tools/list`, `tools/call gateway.health`), validated `[[rule]]` and Cedar config merged into one compiled set, veto-only store policy, and principal-filtered `tools/list` (ADR-012)
- Optional keyed HMAC-SHA256 audit (`audit_algorithm = "hmac-sha256"` with runtime `audit_key`), per-entry `signature` persistence (migration 006), keyed `/v1/audit/verify`, and fail-closed append-before-return on covered MCP/mutating API paths (ADR-013)
- Transport-edge credential broker injection with canary/secret-marker scrubbing of agent-visible output
- Request timeout (30 s), max body size (1 MiB), and optional concurrency limits; poison-safe request-path locks (ADR-014 defers native TLS to a reverse proxy)
- Managed attack-bench matrix (fresh local SQLite+stdio gateway per mode), parser fuzz smoke targets, and a recorded 30 s loopback load-smoke baseline (`target_met: false`)
- CI `cargo audit` and `cargo deny check` steps
- Release hardening: four-target native build matrix (Linux/macOS x86_64+aarch64), CycloneDX JSON SBOMs for binaries and source, macOS-safe per-target checksums and combined manifest assembly/verification (`scripts/release_bundle.py`), keyless Sigstore checksum signing, GitHub build provenance attestations, native-arch multi-arch GHCR image builds, compatibility CI, and non-publishing `workflow_dispatch` validation
- Durable approval fields (migration 005) and Postgres advisory-lock tail serialization tests (live Postgres env-gated; S2/HA not production-validated)

### Changed

- Sanitized repository for public release: removed internal planning docs (PRD, architecture, threat model, audit, runbook, status, readiness, security-review packet, design notes, migration references) and added CODE_OF_CONDUCT, CHANGELOG, VERSION, CODEOWNERS, issue/PR templates; architecture decisions are recorded in tracked ADRs under `docs/adr/`
- Current preview status docs aligned to split loopback agent (`:8080`) / admin (`:8081`) listeners, offline token issuance with root public key only in the gateway, and verified audit/secret/limits behavior; `v0.2.0` remains the latest preview tag, with `v0.5.0-beta.1` as the beta candidate on protected `main` (tag pending)

### Security

- `/v1/*` admin HTTP API requires an admin bearer token (`SCOPEGATE_ADMIN_TOKEN`, SHA-256 digest only); `/metrics` requires the same auth and the gateway refuses a non-loopback bind without a token
- MCP principal identity derives only from a verified signed Biscuit token (or `anonymous`); client-supplied `principal` params and unverified bearer headers are ignored
- Store-backed policy bodies are parsed as typed JSON with deny precedence; substring matching on free-form text removed; store policy cannot grant, only veto
- Unsigned plain-JSON token objects are rejected by MCP; only signed encoded Biscuit tokens are accepted
- Approvals require an args-hash binding on creation, resolution requires a resolver distinct from the requester, and MCP rejects unbound approvals; durable SQLite restart persistence and concurrent exactly-one-winner resolution are tested
- Startup no longer injects demo permit rules when no rules are configured; the starter pack permits only protocol handshake/list and `gateway.health` (upstream tools denied until explicitly permitted)
- Compose publishes the gateway on host loopback only and defaults audit hashing to `sha256`; keyed mode requires explicit `audit_algorithm = "hmac-sha256"` and `audit_key`
- Offline token revocations persist idempotently and are audited; config/policy/token/JSON-RPC parser fuzz smoke targets and dependency audit/deny gates are in place

## [0.2.0] - 2026-12-22

Secure-Core Preview (Phase 0). Preview only: not production-ready, no security sign-off, and not the beta release line.

### Added

- Shared strict on-disk config schema for gateway, CLI init, and doctor (`deny_unknown_fields`)
- Scope grammar `action[:resource-glob]` with known MCP action validation and conservative attenuation
- Unique token and child revocation ids; offline token revocations persist idempotently and are audited
- Labeled admin credentials (`[[gateway.admin_credentials]]`) with authenticated resolver identity for approvals
- Internal test coverage for docs/security/release hygiene and admin-plane metrics auth
- GitHub private vulnerability reporting with maintainer contact in `SECURITY.md`

### Fixed

- `init` writes `root_key_path` and CLI token commands resolve `--key` > env > config > default
- Admin token hash loads from config file with environment override
- Approval resolution ignores body principal, uses authenticated credential label, and returns 409 for terminal re-resolution
- Opened private repository advisory GHSA-v63c-9v84-g5jp for v0.1.0 authentication/authorization issues fixed in v0.2.0
- Benign calls after untrusted-content taint no longer require false policy approval; token `max_calls` is counted without global rate limits
- `/metrics` requires admin bearer auth on both combined and split admin routers; admin router serves public health probes for CLI
- Quickstart paths, split-listener ports, CLI default admin URL, and Docker loopback admin port now match the runtime

## [0.1.0] - 2026-12-20

### Added

- First public tag: S1 preview core merged to `main`
- Least-privilege MCP gateway for AI agents (preview, not production-ready)
