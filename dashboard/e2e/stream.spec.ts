import { spawn, type ChildProcess } from 'node:child_process'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test } from '@playwright/test'

const EXPECTED_TOKEN = 'e2e-stream-token'
const DASHBOARD_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..')

async function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createNetServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      srv.close((err) => (err ? reject(err) : resolvePort(port)))
    })
  })
}

async function startMockSseServer(handler: (req: IncomingMessage, res: ServerResponse) => void) {
  const getRequests: { url: string; authorization?: string }[] = []
  const server = createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*')
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept')
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
    if (req.method === 'OPTIONS') {
      res.writeHead(204)
      res.end()
      return
    }
    if (req.url === '/v1/stream') {
      getRequests.push({
        url: req.url,
        authorization: req.headers.authorization,
      })
      handler(req, res)
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not found' }))
  })
  await new Promise<void>((resolveListen, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolveListen())
  })
  const addr = server.address()
  const port = typeof addr === 'object' && addr ? addr.port : 0
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    getRequests,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose())
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections()
        }
      }),
  }
}

async function waitForHttp(url: string, getOutput: () => string, timeoutMs = 20000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  let lastErr = ''
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url)
      if (res.ok) return
      lastErr = `HTTP ${res.status}`
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e)
    }
    await new Promise((r) => setTimeout(r, 150))
  }
  throw new Error(`Timed out waiting for Vite server at ${url} (last: ${lastErr})\n${getOutput()}`)
}

async function startVite(apiBaseUrl: string, apiToken: string): Promise<{ url: string; stop: () => Promise<void> }> {
  const port = await getFreePort()
  const viteBin = resolve(DASHBOARD_DIR, 'node_modules', 'vite', 'bin', 'vite.js')
  let output = ''
  const child: ChildProcess = spawn(
    process.execPath,
    [viteBin, '--host', '127.0.0.1', '--port', String(port), '--strictPort', '--bypass-lock'],
    {
      cwd: DASHBOARD_DIR,
      env: {
        ...process.env,
        VITE_API_BASE_URL: apiBaseUrl,
        VITE_API_TOKEN: apiToken,
      },
      stdio: 'pipe',
    },
  )
  child.stdout?.on('data', (d) => { output += d.toString() })
  child.stderr?.on('data', (d) => { output += d.toString() })
  const stop = async () => {
    if (child.exitCode !== null || child.killed) return
    await new Promise<void>((resolveStop) => {
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL') } catch { /* ignore */ }
        resolveStop()
      }, 3000)
      child.once('exit', () => {
        clearTimeout(timer)
        resolveStop()
      })
      try { child.kill('SIGTERM') } catch {
        clearTimeout(timer)
        resolveStop()
      }
    })
  }
  const url = `http://127.0.0.1:${port}`
  try {
    await waitForHttp(url, () => output)
  } catch (e) {
    await stop()
    throw e
  }
  return { url, stop }
}

test('stream sends bearer token and parses keepalive and gateway events', async ({ page }) => {
  const sse = await startMockSseServer((req, res) => {
    if (req.headers.authorization !== `Bearer ${EXPECTED_TOKEN}`) {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'unauthorized' }))
      return
    }
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
      connection: 'keep-alive',
    })
    res.write(': keepalive\n\n')
    const timer = setTimeout(() => {
      if (!res.writableEnded) {
        res.write('event: gateway\ndata: {"kind":"mcp.request","message":"ping received","task_id":"task-e2e-1","id":"evt-e2e-1"}\n\n')
      }
    }, 50)
    req.on('close', () => clearTimeout(timer))
  })
  const vite = await startVite(sse.baseUrl, EXPECTED_TOKEN)
  try {
    await page.goto(vite.url)
    const stream = page.getByLabel('Gateway event stream')
    await expect(stream.getByText('open', { exact: true })).toBeVisible()
    await expect(stream.getByText('Source: live')).toBeVisible()
    await expect(stream.getByText('Keepalives: 1')).toBeVisible()
    const item = stream.getByRole('listitem').filter({ hasText: 'ping received' })
    await expect(item).toContainText('task-e2e-1')
    expect(sse.getRequests.length).toBeGreaterThanOrEqual(1)
    expect(sse.getRequests[0].authorization).toBe(`Bearer ${EXPECTED_TOKEN}`)
  } finally {
    await vite.stop()
    await sse.close()
  }
})

test('stream 401 surfaces error state instead of silent mock fallback', async ({ page }) => {
  const sse = await startMockSseServer((_req, res) => {
    res.writeHead(401, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'invalid bearer token' }))
  })
  const vite = await startVite(sse.baseUrl, 'wrong-token')
  try {
    await page.goto(vite.url)
    const stream = page.getByLabel('Gateway event stream')
    await expect(stream.getByText('error', { exact: true })).toBeVisible()
    await expect(stream.getByText('mock-fallback')).toHaveCount(0)
    await expect(stream.getByText('Source: live')).toBeVisible()
    await expect(stream.getByRole('alert')).toContainText('401')
    await expect(stream.getByRole('alert')).toContainText('invalid bearer token')
    await expect(stream.getByText('No events yet.')).toBeVisible()
    await expect(stream.getByText('permit fs.read task-001-1 (allow.read)')).toHaveCount(0)
    // React StrictMode double-mounts effects in dev, so capture the count once the
    // 401 error is visible and verify no subsequent retry attempts fire.
    const countAfterError = sse.getRequests.length
    expect(countAfterError).toBeGreaterThanOrEqual(1)
    expect(countAfterError).toBeLessThanOrEqual(2)
    await page.waitForTimeout(1500)
    expect(sse.getRequests).toHaveLength(countAfterError)
  } finally {
    await vite.stop()
    await sse.close()
  }
})
