# Changelog

All notable changes to ScopeGate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- ScopeGate Rust workspace: gateway, core, broker, store, mcp-pool, mcp-front, cli crates
- Least-privilege MCP gateway with signed Biscuit token verification, typed policy rules, taint checks, approvals, credential broker, and hash-chained audit
- Operator CLI `scopegatectl` with one-shot commands and ratatui TUI
- Vite + React + TypeScript dashboard
- Python and TypeScript SDKs
- Docker images and production Compose (SQLite default; `--profile s2` for Postgres/Redis)

### Changed
- Sanitized repository for public v1: removed internal planning docs (PRD, architecture, ADRs, threat model, audit, runbook, status, readiness, security-review packet, T14c design, migration references) and added CODE_OF_CONDUCT, CHANGELOG, VERSION, CODEOWNERS, issue/PR templates

### Security
- `/v1/*` admin HTTP API now requires an admin bearer token (`SCOPEGATE_ADMIN_TOKEN`, SHA-256 digest only); gateway refuses non-loopback bind without one
- MCP principal identity derives only from a verified signed Biscuit token (or `anonymous`); client-supplied `principal` params and unverified bearer headers are ignored
- Store-backed policy bodies are parsed as typed JSON with deny precedence; substring matching on free-form text removed
- Unsigned plain-JSON token objects are rejected by MCP; only signed encoded Biscuit tokens are accepted
- Approvals require an args-hash binding on creation, resolution requires a resolver distinct from the requester, and MCP rejects unbound approvals
- Startup no longer injects demo permit rules when no rules are configured (empty rules = deny-all)
- Compose publishes the gateway on host loopback only and defaults audit hashing to `sha256`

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
