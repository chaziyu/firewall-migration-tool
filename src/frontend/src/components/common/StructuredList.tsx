import type { ReactNode } from 'react'

export type StructuredListItem = {
  id: string
  label: ReactNode
  value?: ReactNode
  meta?: ReactNode
  onClick?: () => void
}

export function StructuredList({
  items,
  ariaLabel,
  className = '',
}: {
  items: StructuredListItem[]
  ariaLabel?: string
  className?: string
}) {
  if (!items.length) return null
  return (
    <ul className={['ui-structured-list', className].filter(Boolean).join(' ')} aria-label={ariaLabel}>
      {items.map((item) => {
        const content = (
          <>
            <div className="ui-structured-main">
              <span className="ui-structured-label">{item.label}</span>
              {item.meta != null ? <span className="ui-structured-meta">{item.meta}</span> : null}
            </div>
            {item.value != null ? <div className="ui-structured-value">{item.value}</div> : null}
          </>
        )
        return (
          <li key={item.id} className="ui-structured-row">
            {item.onClick ? (
              <button type="button" className="ui-structured-btn" onClick={item.onClick}>
                {content}
              </button>
            ) : (
              <div className="ui-structured-static">{content}</div>
            )}
          </li>
        )
      })}
    </ul>
  )
}
