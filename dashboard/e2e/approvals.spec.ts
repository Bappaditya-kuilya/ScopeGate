import { expect, test } from '@playwright/test'

test('timing out a pending approval leaves no further actions', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Approvals', exact: true }).click()
  const row = page.getByRole('row').filter({ hasText: 'apr-301' })
  const actions = row.getByRole('button')
  await expect(actions).toHaveText(['approved', 'denied', 'timed_out'])
  await row.getByRole('button', { name: 'timed_out apr-301' }).click()
  await expect(row.getByRole('cell', { name: 'timed_out', exact: true })).toBeVisible()
  await expect(row.getByText('no actions')).toBeVisible()
  await expect(actions).toHaveCount(0)
})
