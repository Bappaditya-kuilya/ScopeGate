import { forwardRef } from 'react'

export interface GlassInputProps {
  value: string
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void
  placeholder?: string
  type?: 'text' | 'password' | 'search'
  disabled?: boolean
}

export const GlassInput = forwardRef<HTMLInputElement, GlassInputProps>(
  ({ value, onChange, placeholder, type = 'text', disabled, ...rest }, ref) => {
    return (
      <input
        ref={ref}
        type={type}
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        disabled={disabled}
        className="glass-input"
        aria-label={placeholder || undefined}
        aria-disabled={disabled || undefined}
        {...rest}
      />
    )
  }
)

GlassInput.displayName = 'GlassInput'
