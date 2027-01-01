import { expect, test } from '@playwright/test'
import { approvalActions, availableDecisions, normalizeApprovalStatus } from '../src/approvals'

test('only pending approvals can be resolved', () => {
  expect(availableDecisions('pending')).toEqual(['approved', 'denied', 'timed_out'])
  expect(approvalActions).toEqual({ approved: 'approve', denied: 'deny', timed_out: 'timeout' })
  for (const status of ['approved', 'denied', 'timed_out', 'unknown'] as const) {
    expect(availableDecisions(status)).toEqual([])
  }
})

test('timeout aliases resolve to the same terminal status', () => {
  for (const status of ['timed_out', 'timeout', 'expired']) {
    expect(normalizeApprovalStatus(status)).toBe('timed_out')
  }
})

test('missing and unsupported statuses never become pending', () => {
  for (const status of [undefined, null, 'escalated', '']) {
    expect(normalizeApprovalStatus(status)).toBe('unknown')
  }
})
