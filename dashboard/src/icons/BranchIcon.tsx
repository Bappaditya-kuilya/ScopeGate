import type { SVGProps } from 'react'

export default function BranchIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 1-4-4V5a4 4 0 0 1 4-4h16a4 4 0 0 1 4 4v5" />
    </svg>
  )
}
