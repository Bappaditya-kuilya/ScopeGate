import { spawn, type ChildProcess } from 'node:child_process'
import { createServer as createNetServer } from 'node:net'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test } from '@playwright/test'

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

async function startVite(apiBaseUrl: string): Promise<{ url: string; stop: () => Promise<void> }> {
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

test('approval resolve 503 leaves record unchanged and surfaces error without mock fallback', async ({ page }) => {
  const vite = await startVite('/gateway')
  try {
    await page.route('**/gateway/v1/stream', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'unauthorized' }) }),
    )
    await page.route('**/gateway/v1/approvals', async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'ok',
            body: {
              approvals: [
                {
                  id: 'apr-live-1',
                  task_id: 'task-live-1',
                  tool: 'shell.exec',
                  args_hash: 'sha256:live1',
                  status: 'pending',
                  created_at: '2026-12-01T10:00:00Z',
                  resolved_at: null,
                  resolver: null,
                },
              ],
            },
            fail_closed: false,
          }),
        })
        return
      }
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'gateway unavailable' }),
      })
    })

    await page.goto(vite.url)
    await page.getByRole('button', { name: 'Approvals', exact: true }).click()
    const main = page.getByRole('main')
    await expect(main.getByText('apr-live-1')).toBeVisible()
    await expect(main.getByText('live', { exact: true })).toBeVisible()
    await expect(main.getByLabel('1 pending approvals')).toBeVisible()

    await main.getByRole('button', { name: 'approved apr-live-1' }).click()
    await expect(main.getByRole('alert')).toContainText('gateway unavailable')
    await expect(main.getByText('live', { exact: true })).toBeVisible()
    await expect(main.getByLabel('1 pending approvals')).toBeVisible()
    const row = main.getByRole('row').filter({ hasText: 'apr-live-1' })
    await expect(row).toContainText('pending')
    await expect(main.getByText('apr-301')).toHaveCount(0)
  } finally {
    await vite.stop()
  }
})

test('policy save 503 keeps version unchanged and surfaces error without mock version bump', async ({ page }) => {
  const vite = await startVite('/gateway')
  try {
    await page.route('**/gateway/v1/stream', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'unauthorized' }) }),
    )
    let failGet = false
    await page.route('**/gateway/v1/policies', async (route) => {
      if (route.request().method() === 'GET') {
        if (failGet) {
          await route.fulfill({
            status: 503,
            contentType: 'application/json',
            body: JSON.stringify({ error: 'policy read unavailable' }),
          })
          return
        }
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            status: 'ok',
            body: {
              id: 'pol-live',
              version: 3,
              active: true,
              created_at: '2026-12-01T10:00:00Z',
              body: 'version: 3\ndefaults:\n  decision: deny\n',
            },
            fail_closed: false,
          }),
        })
        return
      }
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'policy store unavailable' }),
      })
    })

    await page.goto(vite.url)
    await page.getByRole('button', { name: 'Policies', exact: true }).click()
    const main = page.getByRole('main')
    const meta = main.getByLabel('Policy metadata')
    await expect(meta).toContainText('pol-live')
    await expect(meta.getByRole('row', { name: /^version/ })).toContainText('3')
    await expect(main.getByRole('button', { name: 'Reset mock' })).toHaveCount(0)

    const editor = main.getByLabel('Policy body (YAML/Cedar source)')
    const edited = 'version: 3\ndefaults:\n  decision: allow\n'
    await editor.fill(edited)
    await main.getByRole('button', { name: 'Save draft' }).click()

    await expect(main.getByRole('alert')).toContainText('policy store unavailable')
    await expect(main.getByText('Status: save failed: policy store unavailable')).toBeVisible()
    await expect(meta).toContainText('pol-live')
    await expect(meta.getByRole('row', { name: /^version/ })).toContainText('3')
    await expect(meta).toContainText('live')
    await expect(editor).toHaveValue(edited)

    // Editing the draft clears the stale save failure alert.
    await editor.fill(`${edited}# retry edit\n`)
    await expect(main.getByRole('alert')).toHaveCount(0)
    await expect(main.getByText('Status: unsaved changes')).toBeVisible()

    // Trigger a read fallback in the same page (without reloading) to verify the
    // underlying in-memory mock policy stayed at version 1 with its original body.
    failGet = true
    await main.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(main.getByRole('status')).toContainText('mock fallback')
    await expect(meta).toContainText('pol-1')
    await expect(meta.getByRole('row', { name: /^version/ })).toContainText('1')
    await expect(editor).toHaveValue(/allow\.read/)
  } finally {
    await vite.stop()
  }
})

test('read fallback on approvals 503 is visibly labeled as mock fallback', async ({ page }) => {
  const vite = await startVite('/gateway')
  try {
    await page.route('**/gateway/v1/stream', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'unauthorized' }) }),
    )
    await page.route('**/gateway/v1/approvals', (route) =>
      route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'approvals backend down' }),
      }),
    )

    await page.goto(vite.url)
    await page.getByRole('button', { name: 'Approvals', exact: true }).click()
    const main = page.getByRole('main')
    await expect(main.getByRole('status')).toContainText('mock fallback')
    await expect(main.getByRole('status')).toContainText('approvals backend down')
    await expect(main.getByText('apr-301')).toBeVisible()
  } finally {
    await vite.stop()
  }
})

test('cancelling task revoke prompt sends no revoke request and leaves state unchanged', async ({ page }) => {
  const vite = await startVite('/gateway')
  try {
    let revokeRequests = 0
    await page.route('**/gateway/v1/stream', (route) =>
      route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ error: 'unauthorized' }) }),
    )
    await page.route('**/gateway/v1/tasks', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'ok',
          body: {
            tasks: [
              {
                id: 'task-live-1',
                parent_id: null,
                title: 'Live task',
                status: 'active',
                token_id: 'tok-1',
                scopes: ['read'],
                budget: 100,
                tokens: 10,
                expires_at: '2027-12-01T10:00:00Z',
                revoked: false,
                revocation_reason: null,
                children: [],
              },
            ],
          },
          fail_closed: false,
        }),
      }),
    )
    await page.route('**/gateway/v1/tasks/*/revoke', async (route) => {
      if (route.request().method() === 'POST') revokeRequests += 1
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ status: 'ok', body: {}, fail_closed: false }),
      })
    })

    await page.addInitScript(() => {
      window.prompt = () => null
    })

    await page.goto(vite.url)
    await page.getByRole('button', { name: 'Task Tree', exact: true }).click()
    const main = page.getByRole('main')
    await expect(main.getByText('task-live-1').first()).toBeVisible()

    const details = main.getByLabel('Selected task fields')
    await expect(details.getByRole('row', { name: /^revoked/ })).toContainText('false')

    await main.getByRole('button', { name: 'Revoke task' }).click()
    await page.waitForTimeout(200)

    expect(revokeRequests).toBe(0)
    await expect(details.getByRole('row', { name: /^revoked/ })).toContainText('false')
    await expect(main.getByRole('button', { name: 'Revoke task' })).toBeEnabled()
  } finally {
    await vite.stop()
  }
})
