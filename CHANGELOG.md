# Changelog

All notable changes to ScopeGate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- ScopeGate Rust workspace: gateway, core, broker, store, mcp-pool, mcp-front, cli crates
- Least-privilege MCP gateway with Biscuit token verification, Cedar policy, taint checks, approvals, credential broker, and hash-chained audit
- Operator CLI `scopegatectl` with one-shot commands and ratatui TUI
- Vite + React + TypeScript dashboard
- Python and TypeScript SDKs
- Docker images and production Compose (SQLite default; `--profile s2` for Postgres/Redis)

### Changed
- Sanitized repository for public v1: removed internal planning docs (PRD, architecture, ADRs, threat model, audit, runbook, status, readiness, security-review packet, T14c design, migration references) and added CODE_OF_CONDUCT, CHANGELOG, VERSION, CODEOWNERS, issue/PR templates

## [0.1.0] - 2026-12-20

### Added
- First public tag: S1 preview core merged to `main`
- Least-privilege MCP gateway for AI agents (preview, not production-ready)
