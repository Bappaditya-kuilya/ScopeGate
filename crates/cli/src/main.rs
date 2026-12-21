//! `scopegatectl` — CLI and TUI client for a running ScopeGate gateway.
//!
//! This is a client only. It never modifies gateway state except through the
//! documented v1 approval-resolution endpoint.

use clap::{Parser, Subcommand};

use scopegate_ctl::client::Client;
use scopegate_ctl::{commands, tui};

#[derive(Parser, Debug)]
#[command(
    name = "scopegatectl",
    version,
    about = "Inspect and operate a local ScopeGate gateway"
)]
struct Cli {
    /// Gateway base URL (or SCOPEGATE_URL)
    #[arg(long, env = "SCOPEGATE_URL", default_value = "http://127.0.0.1:8080")]
    url: String,

    /// Bearer token sent as Authorization (or SCOPEGATE_TOKEN)
    #[arg(long, env = "SCOPEGATE_TOKEN")]
    token: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Show health, readiness, and metrics summary
    Status,
    /// Open the full-screen terminal UI
    Tui,
    /// List tasks
    Tasks,
    /// Inspect or resolve approvals
    Approvals {
        #[command(subcommand)]
        action: ApprovalAction,
    },
    /// Inspect the audit log and verify its hash chain
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Show the active policy
    Policies,
    /// Initialize config: generate root key, write scopegate.toml, create admin token
    Init {
        #[arg(long, default_value = "scopegate.toml")]
        config: String,
        #[arg(long, default_value = ".scopegate/root.key")]
        key: String,
    },
    /// Doctor: validate config and fail nonzero on unsafe settings
    Doctor {
        #[arg(long, default_value = "scopegate.toml")]
        config: String,
    },
    /// Demo: run a 5-minute blocked-attack flow (requires gateway running)
    Demo {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        url: String,
        #[arg(long, default_value = "SCOPEGATE_TOKEN")]
        token_env: String,
    },
    /// Token lifecycle: issue, attenuate, revoke, inspect (offline signing)
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[derive(Subcommand, Debug)]
enum ApprovalAction {
    /// List approvals, optionally filtered by status
    List {
        #[arg(long)]
        status: Option<String>,
    },
    /// Resolve an approval: approve, deny, or timeout
    Resolve {
        id: String,
        #[arg(value_parser = ["approve", "deny", "timeout"])]
        decision: String,
    },
}

#[derive(Subcommand, Debug)]
enum AuditAction {
    /// Show recent audit events
    List {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Verify the store-backed hash chain
    Verify,
}

#[derive(Subcommand, Debug)]
enum TokenAction {
    /// Issue a signed Biscuit task token (offline, uses root key)
    Issue {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        scope: String,
        #[arg(long)]
        ttl_secs: u64,
        #[arg(long, default_value = "1")]
        max_calls: u32,
    },
    /// Attenuate (narrow) an existing token's scopes/budget/expiry
    Attenuate {
        #[arg(long)]
        parent: String,
        #[arg(long)]
        scope: String,
        #[arg(long, default_value = "1")]
        max_calls: u32,
        #[arg(long)]
        ttl_secs: u64,
    },
    /// Revoke a token via admin API
    Revoke {
        #[arg(long)]
        token_id: String,
    },
    /// Decode and print a token's claims
    Inspect {
        #[arg(long)]
        token: String,
    },
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let client = Client::new(&cli.url, cli.token.clone());

    match cli.command {
        Command::Status => commands::status(&client),
        Command::Tui => tui::run(client),
        Command::Tasks => commands::tasks(&client),
        Command::Approvals { action } => match action {
            ApprovalAction::List { status } => commands::approvals(&client, status.as_deref()),
            ApprovalAction::Resolve { id, decision } => commands::resolve(&client, &id, &decision),
        },
        Command::Audit { action } => match action {
            AuditAction::List { limit } => commands::audit(&client, limit),
            AuditAction::Verify => commands::audit_verify(&client),
        },
        Command::Policies => commands::policy(&client),
        Command::Init { config, key } => commands::init(&config, &key),
        Command::Doctor { config } => commands::doctor(&config),
        Command::Demo { url, token_env } => commands::demo(&url, &token_env),
        Command::Token { action } => match action {
            TokenAction::Issue {
                agent,
                scope,
                ttl_secs,
                max_calls,
            } => commands::token_issue(&agent, &scope, ttl_secs, max_calls),
            TokenAction::Attenuate {
                parent,
                scope,
                max_calls,
                ttl_secs,
            } => commands::token_attenuate(&parent, &scope, max_calls, ttl_secs),
            TokenAction::Revoke { token_id } => commands::token_revoke(&client, &token_id),
            TokenAction::Inspect { token } => commands::token_inspect(&token),
        },
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("scopegatectl: {e}");
        std::process::exit(1);
    }
}
