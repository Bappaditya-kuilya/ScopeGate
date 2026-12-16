import type { SVGProps } from 'react'

export default function EyeIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11-8z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  )
}
