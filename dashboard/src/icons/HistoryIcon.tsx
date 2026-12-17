import type { SVGProps } from 'react'

export default function HistoryIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 12v2" />
      <circle cx="21" cy="14" r="7" />
      <path d="M21 12c1.118 0 2.091-.597 2.627-1.437" />
    </svg>
  )
}
