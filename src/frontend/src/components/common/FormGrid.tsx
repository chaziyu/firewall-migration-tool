import type { ReactNode } from 'react'

export function FormGrid({
  children,
  className = '',
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div className={['ui-form-grid', className].filter(Boolean).join(' ')}>
      {children}
    </div>
  )
}
