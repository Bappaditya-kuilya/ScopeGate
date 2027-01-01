# scopegatectl

Small CLI and full-screen TUI client for a running ScopeGate gateway.

It is a **client only**: it talks to the documented v1 HTTP API and never links
gateway internals. It only mutates gateway state through approval resolution
(`POST /v1/approvals/:id/resolve`) and token revocation
(`POST /v1/tasks/:id/revoke`).

## Run

```bash
cargo run -p scopegate-ctl -- status
cargo run -p scopegate-ctl -- --url http://127.0.0.1:8081 status
SCOPEGATE_URL=http://127.0.0.1:8081 SCOPEGATE_TOKEN=... cargo run -p scopegate-ctl -- tui
```

Start a local gateway first, for example `./scripts/run_sqlite_demo.sh`.

## Commands

| Command | Description |
|---|---|
| `status` | health, readiness, metrics summary |
| `tasks [--limit N] [--offset N]` | list one page of tasks (default 100, max 500) and say when more exist |
| `approvals list [--status pending]` | list approvals |
| `approvals resolve <id> <approve\|deny\|timeout>` | resolve an approval |
| `audit list [--limit N]` | show recent audit events; exits 1 if the audit chain is not verified |
| `audit verify` | verify the store-backed hash chain |
| `policies` | show the active policy |
| `init [--config PATH] [--key PATH]` | generate a root key, write `scopegate.toml`, and print a one-time admin token |
| `token issue --agent NAME --scope SCOPE --ttl-secs N [--max-calls N] [--key PATH]` | issue a signed Biscuit task token (offline) |
| `token attenuate --parent TOKEN --scope SCOPE --ttl-secs N [--max-calls N] [--key PATH]` | narrow an existing token's scope, budget, and expiry (offline) |
| `token inspect --token TOKEN [--key PATH]` | decode and verify a token's claims offline |
| `token revoke --token-id ID` | revoke a token or task via `POST /v1/tasks/:id/revoke` |
| `tui` | full-screen dashboard |

Global flags: `--url` (`SCOPEGATE_URL`, default `http://127.0.0.1:8081`) and
`--token` (`SCOPEGATE_TOKEN`).

## Worked example: token lifecycle

This walks through `init` → `token issue` → `token attenuate` → `token inspect`
→ `token revoke` against a local SQLite demo gateway.

Terminal 1 — start the local SQLite demo gateway:

```bash
export SCOPEGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
export SCOPEGATE_TOKEN="$SCOPEGATE_ADMIN_TOKEN"
./scripts/run_sqlite_demo.sh
```

Terminal 2 — export the same admin token as `SCOPEGATE_TOKEN`, build the CLI
(or use `target/debug/scopegatectl`), and run the lifecycle:

```bash
export SCOPEGATE_TOKEN='<paste-admin-token-from-terminal-1>'
CTL=target/debug/scopegatectl
cargo build -p scopegate-ctl

# 1. Generate a local Ed25519 root key and config in fresh paths (key mode 0600)
DEMO_DIR="$(mktemp -d)"
CONFIG="$DEMO_DIR/scopegate.toml"
KEY="$DEMO_DIR/root.key"
"$CTL" init --config "$CONFIG" --key "$KEY"

# Confirm the gateway is healthy and ready on the admin plane
"$CTL" status

# 2. Issue a parent token (token goes to stdout, status line goes to stderr)
PARENT=$("$CTL" token issue \
  --agent demo-agent \
  --scope tools/call:demo.echo \
  --ttl-secs 3600 \
  --max-calls 5 \
  --key "$KEY")

# 3. Attenuate to a narrower child token (shorter TTL and lower call budget)
CHILD=$("$CTL" token attenuate \
  --parent "$PARENT" \
  --scope tools/call:demo.echo \
  --ttl-secs 600 \
  --max-calls 2 \
  --key "$KEY")

# 4. Inspect the child token offline and grab its revocation_id
"$CTL" token inspect --token "$CHILD" --key "$KEY"
REV_ID=$("$CTL" token inspect --token "$CHILD" --key "$KEY" | awk '/^revocation_id: / { print $2 }')

# 5. Revoke the child token via the gateway admin API
"$CTL" token revoke --token-id "$REV_ID"

# 6. Confirm the revocation is audited and the hash chain verifies
"$CTL" audit list --limit 5
"$CTL" audit verify
```

Expected output (assumes a fresh demo database; paths, IDs, timestamps, metrics
byte count, and — if `.scopegate/scopegate.db` is reused — audit event counts
and sequence numbers will vary):

```text
# init
init: wrote <DEMO_DIR>/scopegate.toml
init: wrote <DEMO_DIR>/root.key (mode 0600)
ADMIN_TOKEN=dff9a027131a6f8710b0b8e70f6f1ef9ca89f2188c3f540e7dcad42c28f6d816  (store it now — shown once)

# status
endpoint : http://127.0.0.1:8081
health   : ok
ready    : yes
metrics  : 2279 bytes (text/plain; version=0.0.4)

# token issue (stderr)
granted scope: tools/call:demo.echo

# token attenuate (stderr)
granted scope: tools/call:demo.echo

# token inspect
revocation_id: child-2621b14b7c7148acb6bd2332d708fed8
scopes: [Scope("tools/call:demo.echo")]
budget: Budget { max_calls: Some(2) }
expires_at: Some(Expiry(1798564301))

# token revoke
revoked child-2621b14b7c7148acb6bd2332d708fed8

# audit list --limit 5
chain_verified=true events=1
SEQ	TS	TOOL	DECISION	REASON
1	1798563701	token.revoke	revoked	

# audit verify
ok=true checked_events=1 first_bad_seq=None
```

Gotchas:

- **Scope syntax**: `--scope` must be a known MCP action or `action:resource-glob`
  (for example `tools/call:demo.echo`). Passing a bare tool name like `demo.echo`
  is rejected.
- **Root key resolution order**: offline token commands (`issue`, `attenuate`,
  `inspect`) look up the key in order: `--key`, `SCOPEGATE_ROOT_KEY`,
  `root_key_path` in config (`SCOPEGATE_CONFIG`, `GATEWAY_CONFIG`, or
  `./scopegate.toml`), `./.scopegate/root.key` (if present), and finally
  `$HOME/.scopegate/root.key`.
- **`stdout` vs `stderr`**: `token issue` and `token attenuate` write the raw
  token to `stdout` and `granted scope: ...` to `stderr`, so `$(...)` captures
  only the token cleanly.
- **Offline inspect vs gateway revocation**: `token inspect` verifies locally
  against the root key and does not query gateway revocation state — it still
  prints the token's claims after revocation. Pass the `revocation_id` from
  `token inspect` to `token revoke` so the gateway enforces and audits it.
- **Demo admin token**: `./scripts/run_sqlite_demo.sh` reads
  `SCOPEGATE_ADMIN_TOKEN` from the environment (not the `ADMIN_TOKEN` printed by
  `scopegatectl init`) when using its generated demo config.

## TUI

A btop/abtop-style full-screen dashboard: live header with connection state and
clock, readiness and audit-chain gauges, traffic sparklines fed by the gateway's
Prometheus counters, colour-coded tables, a keybinding strip, and a message ticker.

Keys:

- `Tab` / `←` `→` — switch tabs
- `j` `k` / `↑` `↓` — select a row
- `r` — manual refresh (also auto-refreshes every 2s)
- `a` / `d` / `x` — approve / deny / timeout the selected approval
- `t` — cycle themes (`btop`, `amber`, `mono`)
- `q` or `Esc` — quit

## Notes

- Gateway error envelopes are surfaced verbatim, including `fail-closed` errors.
- One-shot commands exit 0 only when the gateway reply is a success: `status` is
  `Ok` or `Accepted`, `fail_closed` is false, and the HTTP status is 2xx. A reply
  that fails any of these exits 1, even when it carries a body.
  Exceptions: `status` only reports unavailable metrics, and `demo` expects its
  request without a token to be rejected and continues if it cannot read the
  audit log.
- `audit list` also exits 1 when `chain_verified=false`, including on a 200 reply
  from a gateway running with `fail_closed = false`. The events are still printed
  to `stdout`; the reason goes to `stderr`.
- A missing active policy is reported as an error, not shown as empty state.
- `tui` requires an interactive terminal; one-shot commands work anywhere.
- Output is plain tab-separated text so it can be piped or parsed.

This is preview tooling against a preview gateway. It is not a security or
sign-off surface.
