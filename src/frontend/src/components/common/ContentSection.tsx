import type { ReactNode } from 'react'
import { SectionHeader } from './SectionHeader'

export function ContentSection({
  title,
  description,
  actions,
  headingLevel = 'h3',
  divided = false,
  className = '',
  children,
}: {
  title?: ReactNode
  description?: ReactNode
  actions?: ReactNode
  headingLevel?: 'h2' | 'h3' | 'h4'
  divided?: boolean
  className?: string
  children: ReactNode
}) {
  return (
    <section className={['ui-section', divided ? 'ui-section-divided' : '', className].filter(Boolean).join(' ')}>
      {title ? (
        <SectionHeader
          title={title}
          description={description}
          actions={actions}
          headingLevel={headingLevel}
        />
      ) : null}
      {children}
    </section>
  )
}
