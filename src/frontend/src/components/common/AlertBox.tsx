import type { ReactNode } from 'react'
import { Button } from './Button'

export type AlertTone = 'info' | 'warn' | 'success' | 'danger'

export function AlertBox({
  children,
  tone = 'info',
  title,
  role,
  className = '',
  compact = false,
  actions,
  onDismiss,
}: {
  children: ReactNode
  tone?: AlertTone
  title?: string
  role?: 'status' | 'alert'
  className?: string
  compact?: boolean
  actions?: ReactNode
  onDismiss?: () => void
}) {
  const content = <>{title ? <strong className="ui-alert-title">{title}</strong> : null}{children}</>
  const controls = (actions || onDismiss) ? <div className="ui-alert-actions">
    {actions}
    {onDismiss && <Button type="button" variant="text" size="compact" iconOnly aria-label="Dismiss notification" title="Dismiss notification" onClick={onDismiss}>×</Button>}
  </div> : null
  return (
    <div
      className={['ui-alert', `ui-alert-${tone}`, compact && 'ui-alert-compact', className].filter(Boolean).join(' ')}
      role={role ?? (tone === 'danger' ? 'alert' : 'status')}
    >
      {compact ? <div className="ui-alert-content">{content}</div> : title ? <strong className="ui-alert-title">{title}</strong> : null}
      {compact ? controls : <>{children}{controls}</>}
    </div>
  )
}
