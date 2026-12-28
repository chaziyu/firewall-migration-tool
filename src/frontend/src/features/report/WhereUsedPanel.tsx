import { useEffect, useRef, useState, type RefObject } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { WhereUsedResponse } from '../source/types'
import { searchWhereUsed } from '../source/sourceApi'
import { downloadCsvRows, estimateColumnWidthPx, fieldLabel } from './presentation/columns'
import { cellSummary, columnWidth, isMonoColumn } from './reportFormatting'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { isQuickSearchTarget, type QuickSearchTarget } from './quickSearchNavigation'

export function WhereUsedSearchContent({
  vendor,
  sourceEvidence,
  inputRef,
  compact = false,
  onNavigate,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  inputRef?: RefObject<HTMLInputElement | null>
  compact?: boolean
  onNavigate?: (target: QuickSearchTarget) => void
}) {
  const [query, setQuery] = useState('')
  const [loadingSource, setLoadingSource] = useState<SourceEvidence | null>(null)
  const [errorState, setErrorState] = useState<{ source: SourceEvidence; message: string } | null>(null)
  const [resultState, setResultState] = useState<{ source: SourceEvidence; data: WhereUsedResponse } | null>(null)
  const loading = loadingSource === sourceEvidence
  const error = errorState?.source === sourceEvidence ? errorState.message : null
  const result = resultState?.source === sourceEvidence ? resultState.data : null
  const requestId = useRef(0)
  useEffect(() => () => { requestId.current += 1 }, [sourceEvidence])

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault()
    const trimmed = query.trim()
    if (!trimmed) {
      setErrorState({ source: sourceEvidence, message: 'Enter an IP address, CIDR subnet, IP range, or object name.' })
      return
    }
    setLoadingSource(sourceEvidence)
    setErrorState(null)
    const current = ++requestId.current
    try {
      const response = await searchWhereUsed(vendor, sourceEvidence, trimmed)
      if (current === requestId.current) setResultState({ source: sourceEvidence, data: response })
    } catch (err) {
      if (current === requestId.current) setErrorState({ source: sourceEvidence, message: err instanceof Error ? err.message : 'Where-used search failed' })
    } finally {
      if (current === requestId.current) setLoadingSource(null)
    }
  }

  function exportAllCsv() {
    if (!result) return
    const flatColumns = new Set<string>(['category'])
    const flatRows: Record<string, unknown>[] = []
    for (const cat of result.categories) {
      for (const col of cat.columns) flatColumns.add(col)
      for (const row of cat.rows) {
        flatRows.push({ category: cat.label, ...row })
      }
    }
    downloadCsvRows(
      [...flatColumns],
      flatRows,
      `${vendor}_where_used_${result.query.replace(/[^A-Za-z0-9_.-]+/g, '_')}.csv`,
    )
  }

  return (
    <div className={compact ? 'where-used-body where-used-body-compact' : 'where-used-body'}>
      <form className="where-used-form" aria-label="Search configuration" onSubmit={handleSubmit}>
        <label className="where-used-input-wrap">
          <span className="visually-hidden">IP, CIDR, or object name</span>
          <input
            ref={inputRef}
            type="search"
            name="query"
            spellCheck={false}
            autoCapitalize="none"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="e.g. 10.10.1.5, 10.10.1.0/24, 10.10.1.1-10.10.1.10, or LAN_SUBNET"
          />
        </label>
        <button type="submit" className="primary-button button-compact" disabled={loading}>
          {loading ? 'Searching…' : 'Search'}
        </button>
        {(result || query || error) && (
          <button
            type="button"
            className="secondary-button button-compact"
            onClick={() => {
              requestId.current += 1
              setLoadingSource(null)
              setQuery('')
              setResultState(null)
              setErrorState(null)
            }}
          >
            Clear
          </button>
        )}
      </form>

      {error && <ErrorBanner message={error} />}

      {!result && !error && compact && (
        <p className="fw-qs-tip">
          Press <kbd className="fw-kbd">Ctrl+K</kbd> anywhere to search references across addresses, NAT/VIPs, policies, routes, and VPNs.
        </p>
      )}
      {vendor === 'cisco_ftd' && <p className="fw-qs-tip">
        Results cover indexed configuration evidence. A missing match does not establish absence from the backup.
      </p>}

      {result && (
        <div className="where-used-results">
          <div className="where-used-meta">
            <div className="where-used-summary">
              <span className="inventory-tone-muted">Mode: {result.query_type.toUpperCase()}</span>
              <span className="inventory-tone-neutral">
                {result.total_matches} {result.total_matches === 1 ? 'match' : 'matches'}
              </span>
            </div>
            {result.total_matches > 0 && (
              <button type="button" className="secondary-button button-compact" onClick={exportAllCsv}>
                Export CSV
              </button>
            )}
          </div>

          {result.resolved_objects.length > 0 && (
            <div className="where-used-resolved">
              <strong>Resolved objects ({result.resolved_objects.length}):</strong>
              <div className="where-used-objects">
                {result.resolved_objects.map((name) => (
                  <span key={name} className="fw-mono">{name}</span>
                ))}
              </div>
            </div>
          )}

          {result.total_matches === 0 ? (
            <p className="where-used-empty">No references matched &ldquo;{result.query}&rdquo;.</p>
          ) : (
            <div className="where-used-categories">
              {result.categories.filter((cat) => cat.count > 0).map((cat) => (
                <section key={cat.key} className="where-used-category">
                  <h4>
                    {cat.label} <span className="where-used-cat-count">({cat.count})</span>
                  </h4>
                  <DataTable
                    rows={cat.rows}
                    columns={cat.columns.map((col): DataTableColumn<Record<string, unknown>> => ({
                      key: col,
                      label: fieldLabel(col),
                      widthPx: estimateColumnWidthPx(col, cat.rows),
                      widthKind: columnWidth(col),
                      mono: isMonoColumn(col),
                      cellText: (row) => cellSummary(row[col]),
                      ...(col === 'name' && onNavigate ? { renderCell: (row: Record<string, unknown>, _index: number, text: string) =>
                        isQuickSearchTarget(row.navigation)
                          ? <button type="button" className="text-button" onClick={() => onNavigate(row.navigation as QuickSearchTarget)}>{text}</button>
                          : text } : {}),
                    }))}
                    rowKey={(_row, idx) => `${cat.key}-${idx}`}
                    ariaLabel={cat.label}
                    wrapClassName="where-used-table-wrap"
                    tableClassName="where-used-table"
                  />
                </section>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function WhereUsedPanel({
  vendor,
  sourceEvidence,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
}) {
  return (
    <details className="where-used-panel">
      <summary className="where-used-summary">
        <span>Global IP / Object &ldquo;Where-Used&rdquo; Search</span>
        <span className="where-used-hint">
          Search IPv4, CIDR, IP range, or object name across addresses, NAT/VIPs, policies, routes &amp; VPNs
        </span>
      </summary>
      <WhereUsedSearchContent vendor={vendor} sourceEvidence={sourceEvidence} />
    </details>
  )
}
