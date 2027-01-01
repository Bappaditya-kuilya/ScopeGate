//! Gateway binary entrypoint.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use gateway::{config, mcp, server, state::AppState};
use store::{BackendKind, InMemoryStore, PostgresStore, SqliteStore, Store, StoreConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

fn stdio_mode_requested(args: impl IntoIterator<Item = String>) -> bool {
    args.into_iter().any(|a| a == "--stdio" || a == "stdio")
}

fn sqlite_database_url_or_default(configured: Option<&str>) -> String {
    configured
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("sqlite://scopegate.db")
        .to_string()
}

/// Redact the password in a database URL for logging (`scheme://user:pass@host`
/// becomes `scheme://user:REDACTED@host`). URLs without credentials are returned
/// unchanged. Startup logs must never contain database passwords.
fn redact_url_password(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let Some(at) = rest.find('@') else {
        return url.to_string();
    };
    match rest[..at].find(':') {
        Some(colon) => format!(
            "{}://{}:REDACTED@{}",
            &url[..scheme_end],
            &rest[..colon],
            &rest[at + 1..]
        ),
        None => url.to_string(),
    }
}

fn healthcheck_requested(args: impl IntoIterator<Item = String>) -> bool {
    args.into_iter()
        .any(|a| a == "--healthcheck" || a == "healthcheck")
}

fn healthcheck_socket_addr_from(raw: Option<&str>) -> SocketAddr {
    let default = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return default;
    };
    match raw.trim().parse::<SocketAddr>() {
        Ok(addr) if addr.ip().is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port()))
        }
        Ok(addr) => addr,
        Err(_) => default,
    }
}

fn healthcheck_socket_addr() -> SocketAddr {
    let raw = std::env::var("GATEWAY_ADDR")
        .ok()
        .or_else(|| std::env::var("SCOPEGATE_BIND_ADDR").ok());
    healthcheck_socket_addr_from(raw.as_deref())
}

fn healthcheck_status_ok(status_line: &str) -> bool {
    status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200")
}

/// Refuse to expose the admin HTTP API on a non-loopback address without an
/// admin bearer token. The `/v1/*` routes are admin-only; binding them to a
/// publicly reachable interface without a token would make them unauthenticated.
fn enforce_admin_token_for_bind(
    is_http: bool,
    addr: SocketAddr,
    has_admin_token: bool,
) -> anyhow::Result<()> {
    if is_http && !addr.ip().is_loopback() && !has_admin_token {
        anyhow::bail!(
            "refusing to bind admin HTTP API to non-loopback address {addr} without SCOPEGATE_ADMIN_TOKEN (fail-closed)"
        );
    }
    Ok(())
}

fn run_healthcheck() -> anyhow::Result<()> {
    let addr = healthcheck_socket_addr();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf)?;
    let response = String::from_utf8_lossy(&buf[..n]);
    let status_line = response.lines().next().unwrap_or_default();
    if healthcheck_status_ok(status_line) {
        Ok(())
    } else {
        anyhow::bail!("gateway healthcheck failed: {status_line}")
    }
}

/// Configure the tracing subscriber. MCP stdio traffic stays on stdout, so all
/// tracing events are emitted to stderr. `RUST_LOG` (via `EnvFilter`) controls
/// verbosity; `gateway=info` and `tower=warn` are the defaults.
fn init_tracing() {
    let filter = EnvFilter::from_default_env()
        .add_directive(
            "gateway=info"
                .parse()
                .expect("gateway=info is a valid tracing directive"),
        )
        .add_directive(
            "tower=warn"
                .parse()
                .expect("tower=warn is a valid tracing directive"),
        );
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

fn main() -> anyhow::Result<()> {
    if healthcheck_requested(std::env::args()) {
        return run_healthcheck();
    }
    // Keep MCP stdio stdout clean for protocol traffic.
    init_tracing();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn serve_stdio(state: Arc<AppState>) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req = mcp::McpRequest {
            method: String::new(),
            payload_json: trimmed.to_string(),
            upstream: None,
        };
        let span =
            tracing::info_span!("gateway.stdio.request", method = %req.method, fail_closed = false);
        let _request = span.enter();
        let resp = mcp::handle_mcp_request_async(&state, req).await;
        span.record("fail_closed", resp.fail_closed);
        stdout.write_all(resp.payload_json.as_bytes()).await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

/// Apply startup-only config overrides.
///
/// Deliberately injects no permissive default rules: a gateway started without
/// configured rules keeps an empty rule set, which policy evaluation treats as
/// deny-all (fail-closed, F-06).
fn finalize_startup_config(cfg: &mut config::GatewayConfig) {
    // CLI override for stdio proof/source runs.
    if stdio_mode_requested(std::env::args()) {
        cfg.mcp_mode = config::McpMode::Stdio;
    }
}

// (URL heuristics handled in config; startup honors explicit store selection)

async fn async_main() -> anyhow::Result<()> {
    let (mode, state, store_kind, agent_addr, admin_addr) = {
        let _startup = tracing::info_span!("gateway.startup").entered();
        // Load config from scopegate.toml if present, else env/defaults; keep fail-closed.
        let path = std::env::var("GATEWAY_CONFIG")
            .or_else(|_| std::env::var("SCOPEGATE_CONFIG"))
            .unwrap_or_else(|_| "scopegate.toml".to_string());
        let mut cfg =
            config::load_gateway_config_from_path(&path).map_err(|e| anyhow::anyhow!("{e}"))?;
        finalize_startup_config(&mut cfg);

        // Attach store by explicit selection; durable backends fail closed on
        // init/connect/migrate/health errors.
        let store: Arc<dyn Store> = match cfg.store_selection {
            config::StoreSelection::Postgres => {
                let db_url = cfg.store_database_url.clone().ok_or_else(|| {
                    anyhow::anyhow!(
                        "postgres store selected but database URL missing (fail-closed)"
                    )
                })?;
                let store_cfg = StoreConfig {
                    backend: BackendKind::Postgres,
                    database_url: db_url.clone(),
                    fail_closed_on_audit_error: cfg.fail_closed,
                };
                let mut pg = PostgresStore::new(store_cfg).map_err(|e| {
                    anyhow::anyhow!("postgres store init failed (fail-closed): {e}")
                })?;
                pg.connect().await.map_err(|e| {
                    anyhow::anyhow!("postgres store connect failed (fail-closed): {e}")
                })?;
                pg.migrate().await.map_err(|e| {
                    anyhow::anyhow!("postgres store migrate failed (fail-closed): {e}")
                })?;
                pg.health_check().await.map_err(|e| {
                    anyhow::anyhow!("postgres store health check failed (fail-closed): {e}")
                })?;
                tracing::info!(database_url = %redact_url_password(&db_url), "using postgres durable store");
                Arc::new(pg)
            }
            config::StoreSelection::SqliteWal => {
                let db_url = sqlite_database_url_or_default(cfg.store_database_url.as_deref());
                let store_cfg = StoreConfig {
                    backend: BackendKind::SqliteWal,
                    database_url: db_url.clone(),
                    fail_closed_on_audit_error: cfg.fail_closed,
                };
                let mut sqlite = SqliteStore::new(store_cfg)
                    .map_err(|e| anyhow::anyhow!("sqlite store init failed (fail-closed): {e}"))?;
                sqlite.connect().await.map_err(|e| {
                    anyhow::anyhow!("sqlite store connect failed (fail-closed): {e}")
                })?;
                sqlite.migrate().await.map_err(|e| {
                    anyhow::anyhow!("sqlite store migrate failed (fail-closed): {e}")
                })?;
                sqlite.health_check().await.map_err(|e| {
                    anyhow::anyhow!("sqlite store health check failed (fail-closed): {e}")
                })?;
                tracing::info!(database_url = %redact_url_password(&db_url), "using sqlite durable store");
                Arc::new(sqlite)
            }
            config::StoreSelection::InMemory => Arc::new(InMemoryStore::default()),
        };
        let store_kind = store.backend().to_string();

        let mut app = AppState::fail_closed().with_store(store);
        let listen_addr = cfg.listen_addr.clone();
        let admin_listen_addr = cfg.admin_listen_addr.clone();
        let max_concurrent_requests = cfg.max_concurrent_requests;
        app.config = cfg;
        // Concurrency cap across both listeners; None means unlimited.
        if let Some(max_concurrent) = max_concurrent_requests {
            app = app
                .with_concurrency_semaphore(Arc::new(tokio::sync::Semaphore::new(max_concurrent)));
        }
        app.configure_mcp_runtime();
        // Fail closed when MCP upstreams are configured but runtime wiring is unavailable.
        if !app.config.mcp_upstreams.is_empty() && !app.has_mcp_runtime().await {
            anyhow::bail!(
                "startup MCP runtime wiring failed (fail-closed): configured upstreams unavailable"
            );
        }
        // Startup hook checks/state prep (rate-limit state, revocation sync, optional approval rehydration). Fail closed.
        app.prepare_runtime_hooks().await.map_err(|e| {
            anyhow::anyhow!("startup runtime hook preparation failed (fail-closed): {e}")
        })?;

        // Opt-in Redis SSE fan-out (observability only): failures degrade to
        // local-only events and never block or fail startup/enforcement.
        if let Some(redis_url) = app.config.redis_url.clone() {
            if !app.enable_redis_event_bus(&redis_url).await {
                tracing::warn!("redis event bus unavailable at startup; continuing local-only");
            }
        }

        // S1 startup rehydration (fail-closed) to keep broker/store views consistent across restarts.
        // Avoid duplicate query when approval-store hook already rehydrated during prepare.
        if !app.config.runtime_hooks.use_approval_store {
            app.rehydrate_pending_approvals_from_store()
                .await
                .map_err(|e| {
                    anyhow::anyhow!("startup approval rehydration failed (fail-closed): {e}")
                })?;
        }

        let mode = app.config.mcp_mode;
        let state = Arc::new(app);
        state.spawn_health_poller();
        state.spawn_approval_poller();
        let agent_addr_str = std::env::var("GATEWAY_ADDR")
            .ok()
            .or_else(|| listen_addr.clone())
            .unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let agent_addr: SocketAddr = agent_addr_str
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8080)));
        let admin_addr_str = std::env::var("GATEWAY_ADMIN_ADDR")
            .ok()
            .or_else(|| admin_listen_addr.clone())
            .unwrap_or_else(|| "127.0.0.1:8081".to_string());
        let admin_addr: SocketAddr = admin_addr_str
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8081)));
        // Fail closed before serving: no unauthenticated admin API on a public interface.
        enforce_admin_token_for_bind(
            mode == config::McpMode::Http,
            admin_addr,
            !state.config.effective_admin_credentials().is_empty(),
        )?;
        (mode, state, store_kind, agent_addr, admin_addr)
    };

    match mode {
        config::McpMode::Stdio => {
            tracing::info!(store = %store_kind, "starting gateway MCP stdio server (store wired, fail-closed defaults)");
            serve_stdio(state).await
        }
        config::McpMode::Http => {
            let _serve =
                tracing::info_span!("gateway.serve.http", %agent_addr, admin = %admin_addr, store = %store_kind).entered();
            tracing::info!(%agent_addr, admin = %admin_addr, store = %store_kind, "starting gateway HTTP server (store wired, fail-closed defaults)");
            server::serve_split(agent_addr, admin_addr, state).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        enforce_admin_token_for_bind, finalize_startup_config, healthcheck_socket_addr_from,
        healthcheck_status_ok, redact_url_password, sqlite_database_url_or_default,
        stdio_mode_requested,
    };
    use gateway::config;
    use std::net::SocketAddr;

    #[test]
    fn startup_config_without_rules_stays_deny_all() {
        // F-06: no implicit demo permit rules may be injected for an
        // unconfigured gateway; an empty rule set must deny.
        let mut cfg = config::GatewayConfig::default();
        cfg.rules.clear();
        finalize_startup_config(&mut cfg);
        assert!(cfg.rules.is_empty());
        let req =
            scopegate_core::policy::PolicyRequest::new("anonymous", "tools/call", "gateway.health");
        let eval = scopegate_core::policy::evaluate(&req, &cfg.rules);
        assert_ne!(
            eval.decision,
            scopegate_core::policy::PolicyDecision::Permit
        );
    }

    #[test]
    fn admin_token_guard_blocks_public_http_bind_without_token() {
        let public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert!(enforce_admin_token_for_bind(true, public, false).is_err());
        assert!(enforce_admin_token_for_bind(true, public, true).is_ok());
    }

    #[test]
    fn admin_token_guard_allows_loopback_and_stdio() {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(enforce_admin_token_for_bind(true, loopback, false).is_ok());
        let public: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert!(enforce_admin_token_for_bind(false, public, false).is_ok());
    }

    #[test]
    fn stdio_mode_requested_accepts_flag_and_subcommand() {
        assert!(stdio_mode_requested(vec![
            "gateway".to_string(),
            "--stdio".to_string()
        ]));
        assert!(stdio_mode_requested(vec![
            "gateway".to_string(),
            "stdio".to_string()
        ]));
        assert!(!stdio_mode_requested(vec![
            "gateway".to_string(),
            "--http".to_string()
        ]));
        assert!(!stdio_mode_requested(Vec::<String>::new()));
    }

    #[test]
    fn sqlite_database_url_defaults_for_missing_or_blank_values() {
        assert_eq!(
            sqlite_database_url_or_default(None),
            "sqlite://scopegate.db"
        );
        assert_eq!(
            sqlite_database_url_or_default(Some("")),
            "sqlite://scopegate.db"
        );
        assert_eq!(
            sqlite_database_url_or_default(Some("   ")),
            "sqlite://scopegate.db"
        );
        assert_eq!(
            sqlite_database_url_or_default(Some("sqlite://./.scopegate/s1.db")),
            "sqlite://./.scopegate/s1.db"
        );
    }

    #[test]
    fn healthcheck_address_normalizes_unspecified_bind_to_loopback() {
        assert_eq!(
            healthcheck_socket_addr_from(Some("0.0.0.0:8080")).to_string(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            healthcheck_socket_addr_from(Some("127.0.0.1:9090")).to_string(),
            "127.0.0.1:9090"
        );
        assert_eq!(
            healthcheck_socket_addr_from(Some("invalid")).to_string(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            healthcheck_socket_addr_from(None).to_string(),
            "127.0.0.1:8080"
        );
    }

    #[test]
    fn redact_url_password_strips_credentials_and_preserves_plain_urls() {
        assert_eq!(
            redact_url_password("postgres://scopegate:s3cret@postgres:5432/scopegate"),
            "postgres://scopegate:REDACTED@postgres:5432/scopegate"
        );
        assert_eq!(
            redact_url_password("postgres://postgres:5432/scopegate"),
            "postgres://postgres:5432/scopegate"
        );
        assert_eq!(
            redact_url_password("sqlite:///data/scopegate.db?mode=rwc"),
            "sqlite:///data/scopegate.db?mode=rwc"
        );
        assert_eq!(
            redact_url_password("postgres://scopegate@postgres:5432/scopegate"),
            "postgres://scopegate@postgres:5432/scopegate"
        );
    }

    #[test]
    fn healthcheck_status_requires_http_200() {
        assert!(healthcheck_status_ok("HTTP/1.1 200 OK"));
        assert!(!healthcheck_status_ok("HTTP/1.1 503 Service Unavailable"));
        assert!(!healthcheck_status_ok(""));
    }
}
