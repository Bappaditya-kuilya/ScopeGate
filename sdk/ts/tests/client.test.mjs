import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ScopeGateClient, ScopeGateError, parseSseText } from '../dist/index.js';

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

test('stream() rejects cross-origin paths before any fetch', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(200, {}));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 'secret-token', fetchImpl });
  await assert.rejects(async () => {
    for await (const _ev of c.stream({ path: 'https://attacker.example/v1/stream' })) {
      void _ev;
    }
  }, ScopeGateError);
  assert.equal(calls.length, 0);
});

test('stream() sends bearer token, Accept: text/event-stream, and redirect:error', async () => {
  const { calls, fetchImpl } = recordingFetch(() => ({
    ok: true,
    status: 200,
    statusText: 'OK',
    headers: { get: (n) => (n.toLowerCase() === 'content-type' ? 'text/event-stream' : null) },
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(': keepalive\n\nevent: gateway\ndata: {"kind":"mcp.request","task_id":"t1"}\n\n'));
        controller.close();
      },
    }),
  }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 'secret-token', fetchImpl });
  const events = [];
  for await (const ev of c.stream()) {
    events.push(ev);
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${BASE}/v1/stream`);
  assert.equal(calls[0].init.headers.Authorization, 'Bearer secret-token');
  assert.match(calls[0].init.headers.Accept, /^text\/event-stream/);
  assert.equal(calls[0].init.redirect, 'error');
  assert.equal(events.length, 2);
  assert.equal(events[0].keepalive, true);
  assert.equal(events[0].comment, 'keepalive');
  assert.equal(events[1].event, 'gateway');
  assert.equal(events[1].keepalive, false);
  assert.deepEqual(JSON.parse(events[1].data), { kind: 'mcp.request', task_id: 't1' });
});

test('stream() preserves HTTP 401 status and body without retrying', async () => {
  const { calls, fetchImpl } = recordingFetch(() => fakeResponse(401, { fail_closed: true, error: 'unauthorized' }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 'bad-token', fetchImpl });
  await assert.rejects(
    async () => {
      for await (const _ev of c.stream()) {
        void _ev;
      }
    },
    (e) => {
      assert.ok(e instanceof ScopeGateError);
      assert.equal(e.status, 401);
      assert.deepEqual(e.body, { fail_closed: true, error: 'unauthorized' });
      return true;
    },
  );
  assert.equal(calls.length, 1);
});

test('parseSseText discards unterminated events at EOF and keeps delimited ones', () => {
  assert.deepEqual(parseSseText('data: truncated\n'), []);
  assert.deepEqual(parseSseText('data: truncated'), []);
  assert.deepEqual(parseSseText('data: truncated\r'), []);
  const complete = parseSseText('data: complete\n\n');
  assert.equal(complete.length, 1);
  assert.equal(complete[0].data, 'complete');
  const trailingCR = parseSseText('data: complete\r\n\r');
  assert.equal(trailingCR.length, 1);
  assert.equal(trailingCR[0].data, 'complete');
});

test('stream() rejects HTTP 200 responses whose content-type is not text/event-stream', async () => {
  let canceled = false;
  const { calls, fetchImpl } = recordingFetch(() => ({
    ok: true,
    status: 200,
    statusText: 'OK',
    headers: { get: (n) => (n.toLowerCase() === 'content-type' ? 'text/html; charset=utf-8' : null) },
    body: {
      cancel: async () => { canceled = true; },
      getReader: () => { throw new Error('should not read non-SSE body'); },
    },
  }));
  const c = new ScopeGateClient({ baseUrl: BASE, token: 'secret-token', fetchImpl });
  await assert.rejects(
    async () => {
      for await (const _ev of c.stream()) {
        void _ev;
      }
    },
    (e) => e instanceof ScopeGateError && e.status === 200 && /text\/event-stream/.test(e.message),
  );
  assert.equal(calls.length, 1);
  assert.equal(canceled, true);
});

test('stream() iterator.return() aborts transport signal without hanging on a cloned response', async () => {
  let capturedSignal;
  let retainedClone;
  let streamController;
  const { fetchImpl } = recordingFetch((_n, _url, init) => {
    capturedSignal = init.signal;
    const body = new ReadableStream({
      start(controller) {
        streamController = controller;
        controller.enqueue(new TextEncoder().encode('event: gateway\ndata: {"kind":"first"}\n\n'));
      },
    });
    const resp = new Response(body, {
      status: 200,
      headers: { 'content-type': 'text/event-stream' },
    });
    retainedClone = resp.clone();
    return resp;
  });

  const c = new ScopeGateClient({ baseUrl: BASE, token: 'secret-token', fetchImpl });
  const it = c.stream();
  const first = await it.next();
  assert.equal(first.done, false);
  assert.equal(first.value.event, 'gateway');

  const returnResult = await Promise.race([
    it.return(),
    new Promise((_, reject) => setTimeout(() => reject(new Error('iterator.return() hung')), 1000)),
  ]);
  assert.equal(returnResult.done, true);
  assert.equal(capturedSignal.aborted, true);

  // Clean up retained clone to avoid leaving an open stream in the test runner.
  try { streamController?.close(); } catch { /* ignore */ }
  await retainedClone.body?.cancel().catch(() => {});
});
