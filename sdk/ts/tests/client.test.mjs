import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ScopeGateClient, ScopeGateError } from '../dist/index.js';

function fakeResponse(status, bodyObj) {
  const text = bodyObj === undefined ? '' : JSON.stringify(bodyObj);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? 'OK' : 'Error',
    headers: { get: (n) => (n.toLowerCase() === 'content-type' ? 'application/json' : null) },
    text: async () => text,
  };
}

function recordingFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    return handler(calls.length, url, init);
  };
  return { calls, fetchImpl };
}

const BASE = 'http://localhost:8081';

test('relative GET sends bearer token to configured origin, redirect:error', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, { status: 'ok', fail_closed: false }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 'secret-token', fetchImpl });
  await c.request('GET', '/healthz');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${BASE}/healthz`);
  assert.equal(calls[0].init.headers.Authorization, 'Bearer secret-token');
  assert.equal(calls[0].init.redirect, 'error');
});

test('same-origin absolute URL is accepted', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, { ok: true }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 't', fetchImpl });
  await c.request('GET', `${BASE}/healthz`);
  assert.equal(calls.length, 1);
});

test('cross-origin absolute URL is rejected before any fetch', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, {}));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 't', fetchImpl });
  await assert.rejects(() => c.request('GET', 'https://attacker.example/collect'), ScopeGateError);
  assert.equal(calls.length, 0);
});

test('protocol-relative and credentialed URLs are rejected', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, {}));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 't', fetchImpl });
  await assert.rejects(() => c.request('GET', '//attacker.example/collect'), ScopeGateError);
  await assert.rejects(() => c.request('GET', 'http://user:pass@localhost:8081/healthz'), ScopeGateError);
  await assert.rejects(() => c.request('GET', 'ftp://localhost:8081/x'), ScopeGateError);
  assert.equal(calls.length, 0);
});

test('constructor rejects credentialed or non-http baseUrl', () => {
  assert.throws(() => new ScopeGateClient({ baseUrl: 'http://user:pass@localhost:8081' }), ScopeGateError);
  assert.throws(() => new ScopeGateClient({ baseUrl: 'ftp://localhost:8081' }), ScopeGateError);
});

test('GET network failure retries once then succeeds', async () => {
  const { calls, fetchImpl } = recordingFetch((n) => {
    if (n === 1) throw new TypeError('fetch failed');
    return fakeResponse(200, { recovered: true });
  });
  const c = new ScopeGateClient({ baseUrl: BASE, fetchImpl });
  const out = await c.request('GET', '/healthz');
  assert.equal(calls.length, 2);
  assert.deepEqual(out, { recovered: true });
});

test('GET 503 retries once', async () => {
  const { calls, fetchImpl } = recordingFetch((n) => (n === 1 ? fakeResponse(503, { error: 'busy' }) : fakeResponse(200, { ok: true })));
  const c = new ScopeGateClient({ baseUrl: BASE, fetchImpl });
  await c.request('GET', '/healthz');
  assert.equal(calls.length, 2);
});

test('POST network failure is NOT retried (exactly one attempt)', async () => {
  const { calls, fetchImpl } = recordingFetch(() => { throw new TypeError('fetch failed'); });
  const c = new ScopeGateClient({ baseUrl: BASE, token: 't', fetchImpl });
  await assert.rejects(() => c.request('POST', '/v1/tasks', { a: 1 }), ScopeGateError);
  assert.equal(calls.length, 1);
});

test('POST 503 is NOT retried and status is preserved', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(503, { error: 'busy' }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 't', fetchImpl });
  await assert.rejects(
    () => c.request('POST', '/v1/tasks', { a: 1 }),
    (e) => e instanceof ScopeGateError && e.status === 503,
  );
  assert.equal(calls.length, 1);
});

test('query params are encoded onto the resolved URL', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, []));
  const c = new ScopeGateClient({ baseUrl: BASE, fetchImpl });
  await c.request('GET', '/v1/audit', undefined, { q: 'a b', skip: undefined });
  assert.ok(calls[0].url.includes('q=a+b'), calls[0].url);
  assert.ok(!calls[0].url.includes('skip='), calls[0].url);
});

test('audit.query sends only the supported filters that are set', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, { status: 'Ok' }));
  const c = new ScopeGateClient({ baseUrl: BASE, fetchImpl });
  await c.audit.query({ taskId: 't1', decision: 'deny', limit: 5, offset: 0, verify: false, traceId: undefined });
  assert.equal(calls[0].url, `${BASE}/v1/audit`);
  assert.deepEqual(JSON.parse(calls[0].init.body), { task_id: 't1', decision: 'deny', limit: 5, offset: 0, verify: false });
});

test('audit.query rejects unsupported filters before any fetch', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, {}));
  const c = new ScopeGateClient({ baseUrl: BASE, fetchImpl });
  for (const [query, name] of [[{ traceId: 'tr1' }, 'traceId'], [{ taskId: 't1', cursor: 'c1' }, 'cursor'], [{ task_id: 't1' }, 'task_id']]) {
    await assert.rejects(() => c.audit.query(query), (e) => e instanceof ScopeGateError && e.message.includes(name));
  }
  assert.equal(calls.length, 0);
});
