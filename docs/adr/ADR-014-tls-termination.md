# ADR-014: TLS termination

Date: 2026-12-22
Status: Accepted
Supersedes: none

## Context

ScopeGate's gateway listens on plain TCP (`tokio::net::TcpListener`) for both the
agent plane (`:8080`) and the admin plane (`:8081`). No `rustls`, `tokio-rustls`,
or certificate configuration exists in the gateway crate, and no TLS ADR existed
prior to this decision.

Phase 3 (this decision) adds request timeouts, body limits, and concurrency
limits, but does not add native TLS to the gateway binary.

## Decision

ScopeGate continues to terminate TLS outside the gateway for the preview and beta
release lines:

- **Preview / beta (current):** The gateway binds to plain TCP on loopback by
  default (`127.0.0.1:8080` agent, `127.0.0.1:8081` admin). Operators requiring
  TLS terminate it at a reverse proxy (nginx, Cloudflare Tunnel, AWS ALB, etc.)
  placed in front of the gateway. The proxy forwards to the loopback listeners.
- **Admin plane:** Already defaults to loopback and refuses non-loopback binds
  without `SCOPEGATE_ADMIN_TOKEN` (`main.rs:82`). A reverse proxy or local
  tunnel provides TLS for any external admin access.
- **Not in scope for this release:** Native `rustls`/`tokio-rustls` listener,
  certificate management, or mTLS inside the gateway binary.

## Rationale

1. **Preview scope:** `v0.2.0` and `v0.5.0-beta` are explicitly preview, not
   production-hardened. Adding native TLS would expand the crypto surface and
   release-validation burden without a production sign-off.
2. **Loopback default:** Both listeners bind to `127.0.0.1` by default, so the
   primary attack surface is already local. External access requires an explicit
   non-loopback bind, which is guard-railed for the admin plane.
3. **Reverse proxy maturity:** TLS termination at a well-tested proxy (nginx,
   Cloudflare Tunnel, ALB) is more battle-tested than a self-managed rustls
   listener in a preview Rust service.
4. **Simplicity:** No new dependencies, no certificate storage/rotation, no
   mTLS trust store to maintain during the preview/beta window.

## Consequences

- The gateway never presents a TLS endpoint; operators must terminate TLS at a
  reverse proxy if external clients need HTTPS.
- The admin plane's loopback default and `SCOPEGATE_ADMIN_TOKEN` requirement
  remain the primary access controls for `/v1/*` and `/metrics`.
- If native TLS is required in a future release, add `rustls`/`tokio-rustls` to
  the gateway crate, replace `TcpListener::bind` with a `TlsAcceptor`, and write
  a certificate-loading path. Revisit this ADR at that time.

## Open item

Native TLS listener support is a post-beta candidate; it is not required for the
`v0.5.0-beta.1` exit gates.
