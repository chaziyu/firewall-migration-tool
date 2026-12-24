import { useMemo, useState, type FormEvent } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import { downloadCsvRows } from '../report/reportPresentation'
import { runTsfSmartSearch } from './tsfApi'
import type { TsfSmartSearchMatch, TsfSmartSearchResponse } from './types'

const PRESETS: Record<string, string> = {
  Custom: '',
  System: 'error, failed, timeout',
  HA: 'failover, suspended, synchronization',
  VPN: 'IKE, negotiation, mismatch',
  GlobalProtect: 'portal, gateway, authentication',
  Routing: 'BGP, OSPF, adjacency',
  Hardware: 'thermal, alarm, disk',
  Crash: 'crash, core dump, watchdog',
  Interfaces: 'link down, link up, LACP',
  Resources: 'CPU, memory, buffer',
  Panorama: 'out-of-sync, disconnected, commit',
}

const PAGE_SIZE = 25

const TABLE_COLUMNS: DataTableColumn<TsfSmartSearchMatch>[] = [
  { key: 'File', label: 'File', mono: true, sortable: true },
  { key: 'Line', label: 'Line', mono: true, widthKind: 'short', sortable: true },
  { key: 'Text', label: 'Matched Line', mono: true },
]

export function TsfSmartSearchPanel({
  sessionId,
  onOpenInExplorer,
}: {
  sessionId: string
  onOpenInExplorer: (relPath: string, lineNo: number) => void
}) {
  const [preset, setPreset] = useState('Custom')
  const [query, setQuery] = useState('')
  const [mode, setMode] = useState('Any keyword')
  const [scope, setScope] = useState('All files')
  const [pathFilter, setPathFilter] = useState('')
  const [contextLines, setContextLines] = useState(5)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<TsfSmartSearchResponse | null>(null)
  const [fileFilter, setFileFilter] = useState('__all__')
  const [order, setOrder] = useState<'file' | 'most'>('file')
  const [page, setPage] = useState(1)
  const [viewTab, setViewTab] = useState<'cards' | 'table'>('cards')

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    if (!query.trim()) {
      setError('Enter a keyword or phrase.')
      return
    }
    setLoading(true)
    setError(null)
    try {
      const res = await runTsfSmartSearch(sessionId, {
        query: query.trim(),
        mode,
        scope,
        path_filter: pathFilter.trim(),
        context: contextLines,
      })
      setResult(res)
      setFileFilter('__all__')
      setPage(1)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Smart Search failed.')
    } finally {
      setLoading(false)
    }
  }

  const files = useMemo(
    () => (result ? [...new Set(result.matches.map((m) => m.File))].sort() : []),
    [result],
  )

  const filtered = useMemo(() => {
    if (!result) return []
    const base = result.matches.filter((m) => fileFilter === '__all__' || m.File === fileFilter)
    const counts = new Map<string, number>()
    for (const item of base) counts.set(item.File, (counts.get(item.File) ?? 0) + 1)
    return base.slice().sort((a, b) => {
      if (order === 'most') {
        const diff = (counts.get(b.File) ?? 0) - (counts.get(a.File) ?? 0)
        if (diff !== 0) return diff
      }
      const fc = a.File.localeCompare(b.File)
      return fc !== 0 ? fc : a.Line - b.Line
    })
  }, [result, fileFilter, order])

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pageRows = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE)

  return (
    <div className="tsf-subpanel">
      <section className="fw-card" aria-label="TSF Smart Search">
        <div className="fw-sim-header">
          <div>
            <h3 className="fw-sim-title">TSF Smart Search</h3>
            <p className="fw-sim-subtitle">
              Search extracted text directly, including extensionless and large logs (up to 256 MiB / 1,000 hits). Results are offline evidence, not a diagnosis.
            </p>
          </div>
        </div>

        <form className="tsf-form-grid" onSubmit={(e) => void handleSubmit(e)}>
          <div className="tsf-form-row">
            <label className="tsf-field">
              <span>Troubleshooting preset</span>
              <select
                value={preset}
                onChange={(e) => {
                  const next = e.target.value
                  setPreset(next)
                  setQuery(PRESETS[next] ?? '')
                }}
              >
                {Object.keys(PRESETS).map((name) => (
                  <option key={name} value={name}>{name}</option>
                ))}
              </select>
            </label>
            <label className="tsf-field tsf-field-grow">
              <span>Keywords or phrase</span>
              <input
                type="text"
                placeholder="error, timeout, failed"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
            <label className="tsf-field">
              <span>Match type</span>
              <select value={mode} onChange={(e) => setMode(e.target.value)}>
                <option value="Any keyword">Any keyword</option>
                <option value="All keywords">All keywords</option>
                <option value="Exact phrase">Exact phrase</option>
              </select>
            </label>
            <label className="tsf-field">
              <span>Search scope</span>
              <select value={scope} onChange={(e) => setScope(e.target.value)}>
                <option value="All files">All files</option>
                <option value="Filename and path">Filename and path</option>
              </select>
            </label>
          </div>

          <div className="tsf-form-row">
            <label className="tsf-field tsf-field-grow">
              <span>Limit to filename or path (optional)</span>
              <input
                type="text"
                placeholder="show_log_system"
                value={pathFilter}
                onChange={(e) => setPathFilter(e.target.value)}
              />
            </label>
            <label className="tsf-field">
              <span>Context lines</span>
              <select value={contextLines} onChange={(e) => setContextLines(Number(e.target.value))}>
                {[0, 5, 10, 20].map((n) => (
                  <option key={n} value={n}>{n} lines</option>
                ))}
              </select>
            </label>
            <div className="tsf-field-action">
              <Button type="submit" variant="primary" disabled={loading}>
                {loading ? 'Scanning…' : 'Search'}
              </Button>
            </div>
          </div>
          <p className="tsf-muted-note">
            Separate keywords with commas. All keywords must occur on the same line. Exact phrase treats input literally.
          </p>
        </form>
      </section>

      {error && <ErrorBanner message={error} />}

      {result && (
        <section className="fw-card" aria-label="Smart Search results">
          <div className="tsf-metric-strip">
            <div className="tsf-metric-box">
              <span>Returned matches</span>
              <strong>{result.matches.length.toLocaleString()}</strong>
            </div>
            <div className="tsf-metric-box">
              <span>Matching files</span>
              <strong>{files.length.toLocaleString()}</strong>
            </div>
            <div className="tsf-metric-box">
              <span>Files scanned</span>
              <strong>{result.stats.files.toLocaleString()}</strong>
            </div>
          </div>
          <p className="tsf-muted-note" style={{ marginTop: 8 }}>
            {(result.stats.bytes / 1048576).toFixed(1)} MiB scanned · {result.stats.skipped} files skipped · {result.stats.long_lines} oversized lines skipped.
          </p>
          {result.stats.limited && (
            <AlertBox tone="warn" title="Partial Scan">
              Search stopped at the 1,000-result or 256 MiB scan limit. Narrow the path or keywords for more complete results.
            </AlertBox>
          )}

          {result.matches.length === 0 ? (
            <p className="tsf-muted-note" style={{ marginTop: 10 }}>No matches in the scanned data.</p>
          ) : (
            <>
              <div className="tsf-filter-toolbar">
                <label className="tsf-field">
                  <span>Filter matching file</span>
                  <select
                    value={fileFilter}
                    onChange={(e) => {
                      setFileFilter(e.target.value)
                      setPage(1)
                    }}
                  >
                    <option value="__all__">All matching files ({files.length})</option>
                    {files.map((f) => (
                      <option key={f} value={f}>{f}</option>
                    ))}
                  </select>
                </label>
                <label className="tsf-field">
                  <span>Order</span>
                  <select value={order} onChange={(e) => setOrder(e.target.value as 'file' | 'most')}>
                    <option value="file">File and line</option>
                    <option value="most">Most matches per file</option>
                  </select>
                </label>
                <div className="tsf-field-action">
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
                    onClick={() => downloadCsvRows(['File', 'Line', 'Text', 'Context'], filtered, 'tsf_search.csv')}
                  >
                    ⬇ Download CSV
                  </Button>
                </div>
              </div>

              <nav className="report-object-tabs fw-tablist" role="tablist" aria-label="Smart Search view mode" onKeyDown={tabKeyboard}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={viewTab === 'cards'}
                  className={`fw-tab-btn${viewTab === 'cards' ? ' active' : ''}`}
                  onClick={() => setViewTab('cards')}
                >
                  Context cards
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={viewTab === 'table'}
                  className={`fw-tab-btn${viewTab === 'table' ? ' active' : ''}`}
                  onClick={() => setViewTab('table')}
                >
                  Table
                </button>
              </nav>

              {viewTab === 'cards' ? (
                <div className="tsf-context-list">
                  {pageRows.map((hit, idx) => (
                    <details key={`${hit.File}:${hit.Line}:${idx}`} className="tsf-context-card" open={idx < 3}>
                      <summary className="tsf-context-summary">
                        <span className="fw-mono">{hit.Line ? `${hit.File} : ${hit.Line}` : hit.File}</span>
                        <Button
                          type="button"
                          variant="secondary"
                          className="button-compact"
                          onClick={(e) => {
                            e.preventDefault()
                            onOpenInExplorer(hit.File, hit.Line)
                          }}
                        >
                          Open in Explorer
                        </Button>
                      </summary>
                      <pre className="tsf-context-pre">{hit.Context || hit.Text}</pre>
                    </details>
                  ))}
                </div>
              ) : (
                <div style={{ marginTop: 10 }}>
                  <DataTable
                    columns={TABLE_COLUMNS}
                    rows={pageRows}
                    rowKey={(row, idx) => `${row.File}:${row.Line}:${idx}`}
                    onRowClick={(row) => onOpenInExplorer(row.File, row.Line)}
                  />
                </div>
              )}

              {totalPages > 1 && (
                <div className="tsf-pager" style={{ marginTop: 10 }}>
                  <Button type="button" disabled={safePage <= 1} onClick={() => setPage(safePage - 1)}>
                    ← Previous
                  </Button>
                  <span className="tsf-pager-info">
                    Page {safePage} / {totalPages} · {filtered.length.toLocaleString()} matches
                  </span>
                  <Button type="button" disabled={safePage >= totalPages} onClick={() => setPage(safePage + 1)}>
                    Next →
                  </Button>
                </div>
              )}
            </>
          )}
        </section>
      )}
    </div>
  )
}
