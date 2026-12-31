import { randomUUID } from 'node:crypto'
import { expect, test } from '@playwright/test'

// Point this at the served dashboard with authenticated /api/ access.
const url = process.env.COMPOSE_DASHBOARD_URL

test('the Compose dashboard receives live Ops data and events under its CSP', async ({ page, request }) => {
  test.skip(!url, 'Requires the deployed dashboard and gateway')
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', event => {
      console.error('CSP violation', event.violatedDirective, event.blockedURI)
    })
  })
  const violations: string[] = []
  page.on('console', message => {
    if (message.text().startsWith('CSP violation')) violations.push(message.text())
  })

  const response = await page.goto(url!)
  expect(response?.headers()['content-security-policy']).toContain("connect-src 'self'")
  await page.getByRole('button', { name: 'Ops/MCP' }).click()
  await expect(page.getByRole('main').getByText('live', { exact: true })).toBeVisible()
  const stream = page.getByLabel('Gateway event stream')
  await expect(stream.getByText('open', { exact: true })).toBeVisible()
  await expect(stream.getByText('Source: live')).toBeVisible()
  // Send the probe to the agent listener, separate from the admin API.
  const taskId = randomUUID()
  const agent = process.env.COMPOSE_AGENT_URL ?? 'http://127.0.0.1:8080'
  const ping = await request.post(new URL('/mcp', agent).href, {
    data: {
      payload_json: JSON.stringify({ jsonrpc: '2.0', method: 'ping', id: 1, params: { task_id: taskId } }),
    },
  })
  // The gateway emits mcp.request before rejecting the unknown task.
  // This exercises the stream without creating or modifying a real task.
  expect(ping.status()).toBe(403)
  const probe = stream.getByRole('listitem').filter({ hasText: 'mcp.request' }).filter({ hasText: taskId })
  await expect(probe).toContainText('ping')
  expect(violations).toEqual([])
})
