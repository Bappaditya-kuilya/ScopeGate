# ScopeGate Python SDK (preview)

Thin, synchronous HTTP client for the ScopeGate gateway preview APIs. It uses only the Python standard library (`urllib`) and has no runtime dependencies. **Not production-hardened; contracts and behavior may change.**

- Requires Python 3.9 or later.
- Not published to PyPI; install it from a repository checkout.
- Tests use a mocked transport. There are no live-gateway integration tests.

## Install

From the repository root:

```bash
python -m pip install ./sdk/python
```

## Agent and admin listeners

By default the gateway serves two listeners, and neither serves the full API. Use one client per listener:

| Listener | Default address | Routes | Authentication |
|---|---|---|---|
| Agent | `http://127.0.0.1:8080` | `/mcp`, `/healthz`, `/readyz` | Signed Biscuit token inside the JSON-RPC `params` (see [MCP](#mcp)); without one the caller is `anonymous` |
| Admin | `http://127.0.0.1:8081` | `/v1/*`, `/metrics`, `/healthz`, `/readyz` | Admin bearer token on `/v1/*` and `/metrics`; health routes are public |

`ScopeGateClient(token=...)` sends `Authorization: Bearer <token>` on every request, so it is meant for the **admin** token. Do not set it on an agent client: the gateway does not read MCP credentials from that header, and with the default `require_token_scope_for_action = true` it denies a `tools/call` that carries the header without a token in `params`.

On the admin listener, a missing or wrong token returns `401`, and a gateway with no admin credential configured returns `503`. A route requested on the wrong listener returns `404`.

## Coverage

| Area | Methods | Gateway route | Listener |
|---|---|---|---|
| Health | `health()`, `ready()` | `GET /healthz`, `GET /readyz` | both |
| Metrics | `metrics()` (returns text) | `GET /metrics` | admin |
| Tasks | `create_task()`, `list_tasks()`, `get_task()`, `revoke_task()` | `/v1/tasks`, `/v1/tasks/{id}`, `/v1/tasks/{id}/revoke` | admin |
| Audit | `audit.query()`, `audit.verify()` | `POST /v1/audit`, `GET /v1/audit/verify` | admin |
| Approvals | `approvals.list()`, `.get()`, `.create()`, `.resolve()` | `/v1/approvals`, `/v1/approvals/{id}`, `/v1/approvals/{id}/resolve` | admin |
| Policies | `list_policies()` (the active policy only), `upsert_policy()` | `GET/POST /v1/policies` | admin |
| Events | `stream()` | `GET /v1/stream` (SSE) | admin |
| MCP | `mcp()`, `tools.call()` | `POST /mcp` | agent |

For other routes, `client.request(method, path, json_body=..., params=...)` sends a request to the configured origin.

## Usage

### Admin API

Start a local gateway with [`docs/QUICKSTART.md`](../../docs/QUICKSTART.md), then set `SCOPEGATE_ADMIN_TOKEN` to the same admin token in the shell that runs this example. The task uses the `agent` / `tool.invoke` / `tool` rule from the local demo configuration; other configurations may deny it.

```python
import os

from scopegate_sdk import ScopeGateClient, ScopeGateHTTPError

admin = ScopeGateClient(
    base_url="http://127.0.0.1:8081",
    token=os.environ["SCOPEGATE_ADMIN_TOKEN"],
    timeout_s=10,
)

print(admin.ready())

try:
    # "token" is required here. It is a task token description, not a Biscuit.
    # Task IDs are single-use: creating the same ID again returns 409.
    print(admin.create_task({
        "task_id": "task-demo-1",
        "principal": "agent",
        "action": "tool.invoke",
        "resource": "tool",
        "token": {"revocation_id": "rev-demo-1", "scopes": ["tool.invoke"]},
    }))
except ScopeGateHTTPError as e:
    print("task not created:", e.status, e.body)

print(admin.list_tasks())
print(admin.audit.query(task_id="task-demo-1", limit=20))
print(admin.audit.verify())
print(admin.approvals.list(task_id="task-demo-1", status="pending"))

try:
    print(admin.list_policies())
except ScopeGateHTTPError as e:
    print("no active policy:", e.status)  # 404 on a fresh store
```

### MCP

```python
import json

from scopegate_sdk import ScopeGateClient, ScopeGateHTTPError

agent = ScopeGateClient(base_url="http://127.0.0.1:8080", timeout_s=10)

# The gateway returns {"ok", "payload_json", "fail_closed"};
# the JSON-RPC response is a string in payload_json.
envelope = agent.mcp("tools/list")
print(json.loads(envelope["payload_json"])["result"]["tools"])

try:
    result = agent.tools.call("gateway.health")
    print(json.loads(result.raw["payload_json"])["result"])
except ScopeGateHTTPError as e:
    print("denied or failed:", e.status, e.body)
```

Every `tools/call`, including `gateway.health`, needs an explicit policy grant, so a `403` is expected unless the gateway configuration permits it.

To call a tool as an authenticated principal, issue a Biscuit token offline with `scopegatectl token issue` and pass it in `params` through `mcp()`. The gateway must be configured with the matching `biscuit_root_public_key`, and policy must permit the token's principal, which is `token:<revocation id>`:

```python
agent.mcp("tools/call", {"name": "my.tool", "arguments": {}, "token": biscuit_token})
```

### Event stream

`stream()` returns the open `urllib` response. Iterate over its lines and close it yourself:

```python
with admin.stream(timeout_s=30) as events:
    for line in events:
        print(line.decode("utf-8", "replace").rstrip())
```

`timeout_s=None` uses the client's `timeout_s`; it does not disable the timeout. The gateway sends a keepalive every 15 seconds, so use a timeout longer than that.

## Responses and errors

- JSON responses are returned as parsed by the client, without unwrapping. Admin and health routes use a `status` / `body` / `fail_closed` / `error` envelope. `approvals.get()`, `approvals.resolve()` and `tools.call()` return dataclasses that keep the original response in `raw`.
- HTTP error statuses, including policy denials, raise `ScopeGateHTTPError` with `status`, `body` and `url`. For example, `ready()` raises on `503`.
- `audit.verify()` does not raise when the audit chain fails verification. The gateway answers `503` with a report, and the method returns that report (`ok` is `False`, with `first_bad_seq` and `message`). A successful check returns the usual envelope with the report in `body`, so check `ok` instead of relying on an exception. A `503` without a report still raises.
- Connection failures, redirects and rejected URLs raise `ScopeGateError`, the base class of `ScopeGateHTTPError`.
- Redirects are never followed, and absolute URLs outside the origin of `base_url` are rejected, so the bearer token is not sent to another origin.

## Limitations

- `tools.call()` does not parse `payload_json`: `ToolCallResult.output` stays `None` for gateway envelopes. Read `result.raw["payload_json"]` as shown above.
- `tools.call()` sends only the tool name and arguments. Keyword arguments other than `id` are ignored; use `mcp()` to send `token`, `task_id`, `approval_id` or `args_hash`.
- `approvals.resolve()` does not send `args_hash`, and the gateway does not record the `reason` passed to it. `approvals.create()` needs an `args_hash` in its payload.
- `audit.query()` does not send `trace_id` or `cursor`.
- There are no wrappers for `/v1/tasks/{id}/attenuate` or `/v1/audit/anchor`, and no token issuance or attenuation; use `scopegatectl` for tokens.
- No async client, retries or backoff, or parsed event stream.
- `verify_tls=False` disables certificate verification; use it only for local testing. The gateway has no native TLS, so terminate TLS at a reverse proxy.
- The gateway is a pre-beta preview without security sign-off. See [`SECURITY.md`](../../SECURITY.md).

## Development

The `dev` extra installs `pytest`. The tests are offline: they need no gateway, credentials or network access.

Linux and macOS, from the repository root:

```bash
cd sdk/python
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

Windows PowerShell, from the repository root:

```powershell
cd sdk\python
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
```

CI runs the same tests with `unittest`, which needs no installation. From the repository root:

```bash
python3 -m unittest discover -s sdk/python/tests -v
```
