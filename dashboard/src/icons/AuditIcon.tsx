import type { SVGProps } from 'react'

export default function AuditIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 2L3 7l9 5 9-5-9-5z" />
      <path d="M12 17V7" />
      <path d="M8 21h8" />
    </svg>
  )
}
