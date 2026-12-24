import type { ReactNode } from 'react'

export type StatusTone = 'neutral' | 'muted' | 'allow' | 'warn' | 'deny'

/** Passive semantic text; feature-specific helpers own the classification. */
export function StatusText({ children, tone = 'neutral', className = '', title }: {
  children: ReactNode
  tone?: StatusTone
  className?: string
  title?: string
}) {
  return <span className={[`inventory-tone-${tone}`, className].filter(Boolean).join(' ')} title={title}>{children}</span>
}
