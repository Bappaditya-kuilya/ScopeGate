import type { SVGProps } from 'react'

export default function Share2Icon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="18" cy="5" r="3" />
      <circle cx="19" cy="9" r="3" />
      <circle cx="5" cy="19" r="3" />
      <line x1="22" y1="6" x2="15" y2="13" />
      <line x1="8" y1="19" x2="3" y2="24" />
    </svg>
  )
}
