import type { ApprovalDecision, ApprovalStatus } from './types'

export const approvalActions = {
  approved: 'approve',
  denied: 'deny',
  timed_out: 'timeout',
} as const satisfies Record<ApprovalDecision, string>

const decisions = Object.keys(approvalActions) as ApprovalDecision[]

export function availableDecisions(status: ApprovalStatus): readonly ApprovalDecision[] {
  return status === 'pending' ? decisions : []
}

export function normalizeApprovalStatus(status: unknown): ApprovalStatus {
  switch (status) {
    case 'pending':
    case 'approved':
    case 'denied':
    case 'timed_out':
      return status
    // The store persists a timeout as expired.
    case 'expired':
    case 'timeout':
      return 'timed_out'
    default:
      // Missing or unfamiliar states must never enable resolution.
      return 'unknown'
  }
}
