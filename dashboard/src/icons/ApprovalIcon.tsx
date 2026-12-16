import type { SVGProps } from 'react'

export default function ApprovalIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
      <path d="M7 11V7a5 5 0 0 1 5-5h4" />
      <path d="M17 21v-7a4 4 0 0 0-4-4H8" />
    </svg>
  )
}
