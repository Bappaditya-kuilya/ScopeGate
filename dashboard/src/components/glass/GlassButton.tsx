import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import Icon from '../../icons/Icon'

export interface GlassButtonProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onClick' | 'type'> {
  children: ReactNode
  onClick?: (e: React.MouseEvent<HTMLButtonElement>) => void
  variant?: 'primary' | 'secondary' | 'link' | 'ghost'
  disabled?: boolean
  size?: 'sm' | 'md' | 'lg'
  type?: 'button' | 'submit'
}

const sizeStyle = (size: 'sm' | 'md' | 'lg') => {
  switch (size) {
    case 'sm':
      return { padding: '6px 14px', fontSize: '13px', height: '32px' }
    case 'lg':
      return { padding: '20px 28px', fontSize: '17px', height: '56px' }
    default:
      return { padding: '17px 24px', fontSize: '15px', height: '48px' }
  }
}

const variantClass = (variant: GlassButtonProps['variant']): string => {
  switch (variant) {
    case 'primary':
      return 'glass-btn hover:glass--strong'
    case 'secondary':
      return 'glass--soft btn--secondary'
    case 'link':
      return 'glass-transparent btn--link'
    case 'ghost':
    default:
      return 'glass'
  }
}

export const GlassButton = forwardRef<HTMLButtonElement, GlassButtonProps>(
  ({ children, onClick, variant = 'ghost', disabled, size = 'md', type = 'button', className, ...rest }, ref) => {
    const style = { ...sizeStyle(size) }
    const classes = ['glass-btn', variantClass(variant), className || '']
      .filter(Boolean)
      .join(' ')

    return (
      <button
        ref={ref}
        type={type}
        disabled={disabled}
        onClick={disabled ? undefined : onClick}
        className={classes}
        style={style}
        aria-disabled={disabled || undefined}
        {...rest}
      >
        <span className="flex items-center gap-2">
          <Icon name="home" size={16} className="shrink-0" />
          {children}
        </span>
      </button>
    )
  }
)

GlassButton.displayName = 'GlassButton'
