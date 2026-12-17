import type { SVGProps } from 'react'

export default function SettingsIcon({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0z" />
      <path d="M20.5 4a2 2 0 0 0-2.83 0l-.06-.06a2 2 0 0 1-2.83 0 2 2 0 0 0 0 2.83l.06.06a2 2 0 0 1 2.83 0l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 2.83 0l.06.06a2 2 0 0 1 0 2.83l-.06-.06a2 2 0 0 0 2.83 0z" />
      <path d="M3.95 15.25a1.65 1.65 0 0 1 .33 1.82l.06.06a2 2 0 0 1-2.83 0l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0z" />
      <path d="M15 15.34a2 2 0 0 1-2.83 0l-.06-.06a2 2 0 0 1 0-2.83l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 2.83 0z" />
    </svg>
  )
}
