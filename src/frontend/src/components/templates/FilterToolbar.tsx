import type { ReactNode } from 'react'
import styles from './FilterToolbar.module.css'

export type FilterToolbarProps = {
  query: string
  onQueryChange: (next: string) => void
  placeholder?: string
  searchLabel?: string
  onSearchSubmit?: () => void
  resultCount?: number
  totalCount?: number
  filters?: ReactNode
  actions?: ReactNode
  className?: string
  layout?: 'wrap' | 'inline'
}

export function FilterToolbar({
  query,
  onQueryChange,
  placeholder = 'Filter rows…',
  searchLabel = placeholder,
  onSearchSubmit,
  resultCount,
  totalCount,
  filters,
  actions,
  className = '',
  layout = 'wrap',
}: FilterToolbarProps) {
  const showCounts = typeof resultCount === 'number'
  const countLabel = typeof totalCount === 'number' && resultCount !== totalCount
    ? `${resultCount} / ${totalCount}`
    : `${resultCount}`

  return (
    <div className={[styles.toolbar, layout === 'inline' ? styles.inline : '', className].filter(Boolean).join(' ')} data-toolbar-layout={layout === 'inline' ? 'inline' : undefined}>
      <div className={styles.left}>
        <div className={styles.searchWrap}>
          <input
            type="search"
            className={styles.searchInput}
            value={query}
            onChange={(event) => onQueryChange(event.target.value)}
            placeholder={placeholder}
            aria-label={searchLabel}
            onKeyDown={onSearchSubmit ? event => {
              if (event.key === 'Enter' && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229) {
                event.preventDefault()
                onSearchSubmit()
              }
            } : undefined}
          />
          {query && (
            <button
              type="button"
              className={styles.clearBtn}
              onClick={() => onQueryChange('')}
              aria-label="Clear filter"
              title="Clear filter"
            >
              ×
            </button>
          )}
        </div>
        {showCounts && (
          <span className={styles.countText} aria-live="polite">
            {countLabel}
          </span>
        )}
        {filters && <div className={styles.filters}>{filters}</div>}
      </div>
      {actions && <div className={styles.actions}>{actions}</div>}
    </div>
  )
}
