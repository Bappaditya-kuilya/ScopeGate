import { forwardRef, type ReactNode } from 'react'

export interface GlassBadgeProps {
  children: ReactNode
  variant: 'permit' | 'deny' | 'warn' | 'info' | 'pending' | 'healthy'
  className?: string
}

const badgeVariantClass = (variant: GlassBadgeProps['variant']): string => {
  switch (variant) {
    case 'permit':
    case 'healthy':
      return 'badge permit'
    case 'deny':
      return 'badge deny'
    case 'warn':
      return 'badge warn'
    case 'info':
      return 'badge info'
    case 'pending':
      return 'badge pending'
  }
}

export const GlassBadge = forwardRef<HTMLSpanElement, GlassBadgeProps>(
  ({ children, variant, className }, ref) => {
    return (
      <span
        ref={ref}
        className={['glass', badgeVariantClass(variant), className].filter(Boolean).join(' ')}
        role="status"
        aria-label={String(children)}
      >
        {children}
      </span>
    )
  }
)

GlassBadge.displayName = 'GlassBadge'
