// Opt-in scaffold: needs @playwright/test + @axe-core/playwright installed temporarily (see README).
import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

const baseURL = process.env.DASHBOARD_URL ?? 'http://127.0.0.1:4173'
const screens = [
  'Timeline', 'Task Tree', 'Approvals', 'Policies', 'Upstreams',
  'Audit', 'Ops/MCP', 'Benchmark', 'Dry Run',
]

test.use({ baseURL })

test('screens have no axe WCAG 2 A/AA or 2.1 AA violations', async ({ page }) => {
  await page.goto('/')
  for (const screen of screens) {
    await page.getByRole('button', { name: screen, exact: true }).click()
    const { violations } = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
      .analyze()
    expect(violations, `${screen}: ${violations.map(v => v.id).join(', ')}`).toEqual([])
  }
})

test('Timeline details open and close by keyboard', async ({ page }) => {
  await page.goto('/')
  const details = page.getByRole('button', { name: 'Details' }).first()
  await details.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('region', { name: /Details for event/ })).toBeVisible()
  await expect(details).toHaveAttribute('aria-expanded', 'true')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('region', { name: /Details for event/ })).toHaveCount(0)
  await expect(details).toBeFocused()
})
