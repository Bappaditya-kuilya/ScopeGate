import { forwardRef, type ReactNode } from 'react'

export interface GlassPanelProps {
  children: ReactNode
  className?: string
}

export const GlassPanel = forwardRef<HTMLDivElement, GlassPanelProps>(({ children, className }, ref) => {
  return (
    <div ref={ref} className={['glass-panel', className].filter(Boolean).join(' ')} role="region">
      {children}
    </div>
  )
})

GlassPanel.displayName = 'GlassPanel'
