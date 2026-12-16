import { forwardRef, type ReactNode } from 'react'

export interface GlassCardProps {
  children: ReactNode
  title?: string
  className?: string
}

export const GlassCard = forwardRef<HTMLDivElement, GlassCardProps>(
  ({ children, title, className }, ref) => {
    return (
      <div
        ref={ref}
        className={['glass-card', className].filter(Boolean).join(' ')}
        role="region"
        aria-label={title || undefined}
      >
        {title && <span className="label-md block mb-3">{title}</span>}
        {children}
      </div>
    )
  }
)

GlassCard.displayName = 'GlassCard'
