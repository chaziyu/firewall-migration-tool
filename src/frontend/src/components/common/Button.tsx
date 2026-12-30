import type { ButtonHTMLAttributes, ReactNode, Ref } from 'react'

type Props = ButtonHTMLAttributes<HTMLButtonElement> & {
  ref?: Ref<HTMLButtonElement>
  children: ReactNode
  variant?: 'primary' | 'secondary' | 'outline' | 'text'
  size?: 'standard' | 'compact'
  iconOnly?: boolean
}

export function Button({ children, className = '', variant = 'primary', size = 'standard', iconOnly = false, ...props }: Props) {
  return (
    <button
      className={[
        `${variant}-button`,
        size === 'compact' ? 'button-compact' : '',
        iconOnly ? 'button-icon' : '',
        className,
      ].filter(Boolean).join(' ')}
      {...props}
    >
      {children}
    </button>
  )
}
