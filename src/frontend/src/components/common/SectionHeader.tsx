import type { ReactNode } from 'react'

export function SectionHeader({
  title,
  description,
  actions,
  headingLevel = 'h3',
  className = '',
}: {
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
  headingLevel?: 'h2' | 'h3' | 'h4'
  className?: string
}) {
  const Heading = headingLevel
  return (
    <div className={['ui-section-header', className].filter(Boolean).join(' ')}>
      <div className="ui-section-heading-group">
        <Heading className="ui-section-title">{title}</Heading>
        {description ? <p className="ui-section-desc">{description}</p> : null}
      </div>
      {actions ? <div className="ui-section-actions">{actions}</div> : null}
    </div>
  )
}
