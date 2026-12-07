import type { ReactNode } from 'react'
import { ErrorBanner } from '../common/ErrorBanner'
import { LoadingState } from '../common/LoadingState'
import styles from './ToolRunnerTemplate.module.css'

export type ToolRunnerTemplateProps = {
  title: string
  description?: ReactNode
  actions?: ReactNode
  inputPanel: ReactNode
  resultPanel?: ReactNode
  loading?: boolean
  loadingLabel?: string
  error?: string | null
  emptyState?: ReactNode
  hideEmptyResult?: boolean
  layout?: 'stacked' | 'split'
  className?: string
}

export function ToolRunnerTemplate({
  title,
  description,
  actions,
  inputPanel,
  resultPanel,
  loading = false,
  loadingLabel = 'Running check…',
  error = null,
  emptyState,
  hideEmptyResult = false,
  layout = 'stacked',
  className = '',
}: ToolRunnerTemplateProps) {
  const showResultSurface = !hideEmptyResult || loading || Boolean(error) || Boolean(resultPanel) || Boolean(emptyState)

  return (
    <section className={[styles.toolRunner, className].filter(Boolean).join(' ')}>
      <header className={styles.header}>
        <div className={styles.headerCopy}>
          <h2 className={styles.title}>{title}</h2>
          {description && <p className={styles.description}>{description}</p>}
        </div>
        {actions && <div className={styles.actions}>{actions}</div>}
      </header>

      <div className={[styles.body, layout === 'split' ? styles.split : ''].filter(Boolean).join(' ')}>
        <div className={styles.surface}>{inputPanel}</div>

        {showResultSurface && (
          <div className={styles.surface}>
            {loading ? (
              <LoadingState label={loadingLabel} />
            ) : error ? (
              <ErrorBanner message={error} />
            ) : resultPanel ? (
              resultPanel
            ) : emptyState ? (
              emptyState
            ) : (
              <p className={styles.empty}>Run the tool to view results.</p>
            )}
          </div>
        )}
      </div>
    </section>
  )
}
