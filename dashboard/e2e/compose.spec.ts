import { expect, test } from '@playwright/test'

// Point this at the served dashboard with authenticated /api/ access.
const url = process.env.COMPOSE_DASHBOARD_URL

test('the Compose dashboard receives live Ops data and events under its CSP', async ({ page }) => {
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
  expect(violations).toEqual([])
})
