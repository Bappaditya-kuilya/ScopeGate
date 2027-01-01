import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { ScopeGateClient, ScopeGateError } from '../dist/index.js';

async function startServer(handler) {
  const requests = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const bodyText = Buffer.concat(chunks).toString('utf8');
      const record = {
        method: req.method,
        url: req.url,
        headers: req.headers,
        bodyText,
      };
      requests.push(record);
      Promise.resolve()
        .then(() => handler(record, res))
        .catch((error) => {
          if (res.headersSent) return;
          res.statusCode = 500;
          res.setHeader('content-type', 'text/plain');
          res.end(String(error));
        });
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const address = server.address();
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    requests,
    close: () => new Promise((resolve) => {
      server.close(() => resolve());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    }),
  };
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify(payload));
}

function assertAdminBearer(request) {
  assert.equal(request.headers.authorization, 'Bearer test-admin-token');
}

test('integration: health() performs a real GET and unwraps the envelope', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, { status: 'ok', body: { status: 'ok' }, fail_closed: false });
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, timeoutMs: 5000 });
  const result = await client.health();

  assert.deepEqual(result, { status: 'ok' });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/healthz');
});

test('integration: ready() returns the readiness body', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      status: 'ok',
      body: { ready: true, reason: null },
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, timeoutMs: 5000 });
  const result = await client.ready();

  assert.deepEqual(result, { ready: true, reason: null });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/readyz');
});

test('integration: metrics() returns the plain-text body', async (t) => {
  const server = await startServer((req, res) => {
    res.statusCode = 200;
    res.setHeader('content-type', 'text/plain');
    res.end('gateway_requests_total 1');
  });
  t.after(server.close);

  const client = new ScopeGateClient({
    baseUrl: server.baseUrl,
    token: 'test-admin-token',
    timeoutMs: 5000,
  });
  const result = await client.metrics();

  assert.equal(result, 'gateway_requests_total 1');
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/metrics');
  assertAdminBearer(server.requests[0]);
});

test('integration: listTasks() unwraps a task list envelope', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      status: 'ok',
      body: { tasks: [{ id: 't1' }] },
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({
    baseUrl: server.baseUrl,
    token: 'test-admin-token',
    timeoutMs: 5000,
  });
  const result = await client.listTasks();

  assert.deepEqual(result, { tasks: [{ id: 't1' }] });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/v1/tasks');
  assertAdminBearer(server.requests[0]);
});

test('integration: createTask() sends JSON and unwraps the response', async (t) => {
  const payload = { task_id: 't1', principal: 'agent' };
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      status: 'ok',
      body: { id: 't1', state: 'created' },
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({
    baseUrl: server.baseUrl,
    token: 'test-admin-token',
    timeoutMs: 5000,
  });
  const result = await client.createTask(payload);

  assert.deepEqual(result, { id: 't1', state: 'created' });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'POST');
  assert.equal(server.requests[0].url, '/v1/tasks');
  assertAdminBearer(server.requests[0]);
  assert.match(String(server.requests[0].headers['content-type']), /^application\/json/);
  assert.deepEqual(JSON.parse(server.requests[0].bodyText), payload);
});

test('integration: getTask() encodes the task id in the path', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      status: 'ok',
      body: { id: 't/1' },
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({
    baseUrl: server.baseUrl,
    token: 'test-admin-token',
    timeoutMs: 5000,
  });
  const result = await client.getTask('t/1');

  assert.equal(result.id, 't/1');
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/v1/tasks/t%2F1');
  assertAdminBearer(server.requests[0]);
});

test('integration: HTTP 404 throws ScopeGateError with status and body', async (t) => {
  const errorBody = {
    status: 'not_found',
    body: null,
    fail_closed: true,
    error: 'task not found',
  };
  const server = await startServer((req, res) => {
    sendJson(res, 404, errorBody);
  });
  t.after(server.close);

  const client = new ScopeGateClient({
    baseUrl: server.baseUrl,
    token: 'test-admin-token',
    timeoutMs: 5000,
  });

  await assert.rejects(
    () => client.getTask('missing'),
    (error) => {
      assert.ok(error instanceof ScopeGateError);
      assert.equal(error.status, 404);
      assert.equal(error.url, `${server.baseUrl}/v1/tasks/missing`);
      assert.deepEqual(error.body, errorBody);
      return true;
    },
  );
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'GET');
  assert.equal(server.requests[0].url, '/v1/tasks/missing');
  assertAdminBearer(server.requests[0]);
});

test('integration: mcp() sends a JSON-RPC payload_json request', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      ok: true,
      payload_json: JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        result: { protocolVersion: '2024-11-05' },
      }),
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, timeoutMs: 5000 });
  const result = await client.mcp(
    'initialize',
    { clientInfo: { name: 'sdk', version: 'dev' } },
    7,
  );

  assert.deepEqual(result, {
    ok: true,
    payload_json: JSON.stringify({
      jsonrpc: '2.0',
      id: 7,
      result: { protocolVersion: '2024-11-05' },
    }),
    fail_closed: false,
  });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'POST');
  assert.equal(server.requests[0].url, '/mcp');
  assert.match(String(server.requests[0].headers['content-type']), /^application\/json/);
  const sent = JSON.parse(server.requests[0].bodyText);
  assert.equal(typeof sent.payload_json, 'string');
  assert.deepEqual(JSON.parse(sent.payload_json), {
    jsonrpc: '2.0',
    id: 7,
    method: 'initialize',
    params: { clientInfo: { name: 'sdk', version: 'dev' } },
  });
});

test('integration: tools.call() extracts a successful MCP result', async (t) => {
  const server = await startServer((req, res) => {
    sendJson(res, 200, {
      ok: true,
      payload_json: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: { content: [{ type: 'text', text: 'ok' }] },
      }),
      fail_closed: false,
    });
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, timeoutMs: 5000 });
  const result = await client.tools.call(
    'gateway.health',
    { x: 1 },
    { taskId: 't1' },
  );

  assert.equal(result.ok, true);
  assert.deepEqual(result.output, { content: [{ type: 'text', text: 'ok' }] });
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'POST');
  assert.equal(server.requests[0].url, '/mcp');
  assert.match(String(server.requests[0].headers['content-type']), /^application\/json/);
  const sent = JSON.parse(server.requests[0].bodyText);
  assert.deepEqual(JSON.parse(sent.payload_json), {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'gateway.health',
      arguments: { x: 1 },
      task_id: 't1',
    },
  });
});

test('integration: tools.call() throws ScopeGateError on gateway HTTP 404 method-not-found', async (t) => {
  const gatewayErrorBody = {
    ok: false,
    payload_json: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      error: {
        code: -32601,
        message: 'Method not found',
      },
      fail_closed: true,
    }),
    fail_closed: true,
  };
  const server = await startServer((req, res) => {
    sendJson(res, 404, gatewayErrorBody);
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, timeoutMs: 5000 });

  await assert.rejects(
    () => client.tools.call('missing.tool'),
    (error) => {
      assert.ok(error instanceof ScopeGateError);
      assert.equal(error.status, 404);
      assert.equal(error.url, `${server.baseUrl}/mcp`);
      assert.deepEqual(error.body, gatewayErrorBody);
      return true;
    },
  );
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].method, 'POST');
  assert.equal(server.requests[0].url, '/mcp');
  const sent = JSON.parse(server.requests[0].bodyText);
  assert.deepEqual(JSON.parse(sent.payload_json), {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'missing.tool', arguments: {} },
  });
});

test('integration: stream() sends bearer auth, parses split-chunk gateway and keepalive frames, and aborts cleanly', async (t) => {
  let reqClosed = false;
  let receivedHeaders = null;
  const server = createServer((req, res) => {
    receivedHeaders = req.headers;
    if (req.url !== '/v1/stream') {
      sendJson(res, 404, { error: 'not found' });
      return;
    }
    if (req.headers.authorization !== 'Bearer test-admin-token') {
      sendJson(res, 401, { fail_closed: true, error: 'unauthorized' });
      return;
    }
    req.on('close', () => { reqClosed = true; });
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
    });
    res.write(': keepalive\n\n');
    setTimeout(() => {
      res.write('event: gateway\r');
    }, 10);
    setTimeout(() => {
      res.write('\ndata: {"kind":"mcp.request","task_id":"t1"}\r\n\r\n');
    }, 20);
    setTimeout(() => {
      res.write('event: gateway\ndata: {"kind":"stream.lagged","message":"missed 2 events"}\n\n');
    }, 30);
    // Intentionally keep the socket open until the client aborts.
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  t.after(() => new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  }));

  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const client = new ScopeGateClient({ baseUrl, token: 'test-admin-token', timeoutMs: 5000 });
  const ctrl = new AbortController();
  const events = [];

  for await (const ev of client.stream({ signal: ctrl.signal })) {
    events.push(ev);
    if (events.length === 3) ctrl.abort();
  }

  assert.equal(receivedHeaders.authorization, 'Bearer test-admin-token');
  assert.match(String(receivedHeaders.accept), /^text\/event-stream/);
  assert.equal(events.length, 3);
  assert.equal(events[0].keepalive, true);
  assert.equal(events[0].comment, 'keepalive');
  assert.equal(events[1].event, 'gateway');
  assert.equal(events[1].keepalive, false);
  assert.deepEqual(JSON.parse(events[1].data), { kind: 'mcp.request', task_id: 't1' });
  assert.equal(events[2].event, 'gateway');
  assert.deepEqual(JSON.parse(events[2].data), { kind: 'stream.lagged', message: 'missed 2 events' });

  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(reqClosed, true);
});

test('integration: stream() throws ScopeGateError on 401 without retrying', async (t) => {
  const server = await startServer((req, res) => {
    if (req.headers.authorization !== 'Bearer valid-token') {
      sendJson(res, 401, { fail_closed: true, error: 'missing or invalid token' });
      return;
    }
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.end(': keepalive\n\n');
  });
  t.after(server.close);

  const client = new ScopeGateClient({ baseUrl: server.baseUrl, token: 'wrong-token', timeoutMs: 5000 });
  await assert.rejects(
    async () => {
      for await (const _ev of client.stream()) {
        void _ev;
      }
    },
    (error) => {
      assert.ok(error instanceof ScopeGateError);
      assert.equal(error.status, 401);
      assert.equal(error.url, `${server.baseUrl}/v1/stream`);
      assert.deepEqual(error.body, { fail_closed: true, error: 'missing or invalid token' });
      return true;
    },
  );
  assert.equal(server.requests.length, 1);
  assert.equal(server.requests[0].headers.authorization, 'Bearer wrong-token');
});
