import { useMemo, useState, type FormEvent } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { TabBar } from '../../components/templates/TabBar'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { downloadCsvRows } from '../report/presentation/columns'
import { searchTsfEvents } from './tsfApi'
import type { TsfEventRow, TsfEventsSearchResponse } from './types'

const EVENT_COLUMNS: DataTableColumn<TsfEventRow>[] = [
  { key: 'Timestamp', label: 'Timestamp', mono: true, sortable: true },
  { key: 'Level hint', label: 'Level hint', sortable: true },
  { key: 'File', label: 'File', mono: true, sortable: true },
  { key: 'Line', label: 'Line', mono: true, widthKind: 'short', sortable: true },
  { key: 'Text', label: 'Event', mono: true },
]

export function TsfEvidencePanel({
  sessionId,
  onOpenInExplorer,
}: {
  sessionId: string
  onOpenInExplorer: (relPath: string, lineNo: number) => void
}) {
  const [page, setPage] = useState(1)
  const [bundlePage, setBundlePage] = useState(1)
  const [subTab, setSubTab] = useState<'events' | 'bundle'>('events')
  const [pathFilter, setPathFilter] = useState('show_log_system')
  const [query, setQuery] = useState('critical,error,warning,failed')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<TsfEventsSearchResponse | null>(null)

  const [selectedLevels, setSelectedLevels] = useState<string[]>([])
  const [fromTs, setFromTs] = useState('')
  const [toTs, setToTs] = useState('')
  const [selectedIndexes, setSelectedIndexes] = useState<number[]>([])
  const [summary, setSummary] = useState('')
  const [dlStatus, setDlStatus] = useState('')

  async function handleSearch(event: FormEvent) {
    event.preventDefault()
    setLoading(true)
    setError(null)
    try {
      const res = await searchTsfEvents(sessionId, pathFilter, query)
      setResult(res)
      setPage(1)
      setBundlePage(1)
      setSelectedLevels(res.levels)
      setSelectedIndexes([])
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Event search failed.')
    } finally {
      setLoading(false)
    }
  }

  const filteredEvents = useMemo(() => {
    if (!result) return []
    const lvlSet = new Set(selectedLevels)
    return result.events.filter((row) => {
      if (lvlSet.size > 0 && !lvlSet.has(row['Level hint'])) return false
      if (fromTs && row.Timestamp < fromTs) return false
      if (toTs && (!row.Timestamp || row.Timestamp > toTs)) return false
      return true
    })
  }, [result, selectedLevels, fromTs, toTs])

  const hourlyBars = useMemo(() => {
    const counts = new Map<string, number>()
    for (const row of filteredEvents) {
      if (row.Timestamp) {
        const hr = row.Timestamp.slice(0, 13)
        counts.set(hr, (counts.get(hr) ?? 0) + 1)
      }
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [filteredEvents])

  const maxHourCount = useMemo(
    () => Math.max(1, ...hourlyBars.map(([, c]) => c)),
    [hourlyBars],
  )

  const bundleText = useMemo(() => {
    if (!result) return ''
    const chosen = selectedIndexes
      .map((i) => result.events[i])
      .filter(Boolean)
    const header = summary.trim()
    const body = chosen.map((r) => `${r.File}:${r.Line}\n${r.Context || r.Text}`).join('\n\n')
    return [header, body].filter(Boolean).join('\n\n')
  }, [result, selectedIndexes, summary])

  function toggleLevel(level: string) {
    setPage(1)
    setSelectedLevels((prev) =>
      prev.includes(level) ? prev.filter((item) => item !== level) : [...prev, level],
    )
  }

  function toggleEvidenceIndex(idx: number) {
    setSelectedIndexes((prev) =>
      prev.includes(idx) ? prev.filter((i) => i !== idx) : [...prev, idx],
    )
  }

  async function handleDownloadBundle() {
    const blob = new Blob([bundleText], { type: 'text/plain;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, 'tac_evidence.txt')
    if (saved.status === 'saved') {
      setDlStatus(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setDlStatus(`Download started: ${saved.filename}`)
    }
  }

  return (
    <div className="tsf-subpanel tsf-tool-panel">
      <section className="tsf-section" aria-label="Evidence and TAC Bundle">
        <TabBar
          ariaLabel="Evidence sections"
          activeId={subTab}
          onChange={(id) => setSubTab(id as 'events' | 'bundle')}
          tabs={[
            { id: 'events', label: 'Event Search' },
            { id: 'bundle', label: `TAC Evidence Bundle (${selectedIndexes.length})` },
          ]}
        />
      </section>

      {error && <ErrorBanner message={error} />}
      {dlStatus && <Toast message={dlStatus} onDismiss={() => setDlStatus('')} />}

      {subTab === 'events' ? (
        <>
          <section className="tsf-section">
            <form className="tsf-form-row" onSubmit={(e) => void handleSearch(e)}>
              <label className="tsf-field">
                <span>File path contains</span>
                <input type="text" value={pathFilter} onChange={(e) => setPathFilter(e.target.value)} />
              </label>
              <label className="tsf-field tsf-field-grow">
                <span>Keywords (comma separated)</span>
                <input type="text" value={query} onChange={(e) => setQuery(e.target.value)} />
              </label>
              <div className="tsf-field-action">
                <Button type="submit" variant="primary" disabled={loading}>
                  {loading ? 'Scanning…' : 'Search events'}
                </Button>
              </div>
            </form>
          </section>

          {result && (
            <section className="tsf-section">
              <p className="tsf-muted-note">
                Keyword-selected sample only; level hints are text matches, not verified vendor severity. Timestamps have no inferred timezone.
              </p>
              {result.stats.limited && (
                <AlertBox tone="warn" title="Partial Scan">
                  Search stopped at the 1,000-match or 256 MiB scan budget. Date and level filters and CSV export cover collected matches only.
                </AlertBox>
              )}

              <div className="tsf-filter-toolbar">
                <div className="tsf-pill-group" role="group" aria-label="Level hints">
                  {result.levels.map((lvl) => {
                    const active = selectedLevels.includes(lvl)
                    return (
                      <button
                        key={lvl}
                        type="button"
                        className={`tsf-pill-btn${active ? ' active' : ''}`}
                        onClick={() => toggleLevel(lvl)}
                      >
                        {lvl}
                      </button>
                    )
                  })}
                </div>
                <label className="tsf-field">
                  <span>From (YYYY-MM-DD HH:MM:SS)</span>
                  <input type="text" value={fromTs} placeholder="2026-12-01 00:00:00" onChange={(e) => { setFromTs(e.target.value); setPage(1) }} />
                </label>
                <label className="tsf-field">
                  <span>To</span>
                  <input type="text" value={toTs} placeholder="2026-12-01 23:59:59" onChange={(e) => { setToTs(e.target.value); setPage(1) }} />
                </label>
                <div className="tsf-field-action">
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
                    onClick={() => downloadCsvRows(['Timestamp', 'Level hint', 'File', 'Line', 'Text', 'Context'], filteredEvents, 'events.csv')}
                  >
                    ⬇ Export CSV ({filteredEvents.length})
                  </Button>
                </div>
              </div>

              {hourlyBars.length > 0 && (
                <details className="tsf-accordion"><summary>Event distribution ({hourlyBars.length} hourly buckets)</summary><div className="tsf-bar-list">
                  {hourlyBars.map(([hour, cnt]) => (
                    <div key={hour} className="tsf-bar-row">
                      <span className="tsf-bar-label fw-mono">{hour}</span>
                      <div className="tsf-bar-track">
                        <div className="tsf-bar-fill tsf-bar-info" style={{ width: `${Math.round((cnt / maxHourCount) * 100)}%` }} />
                      </div>
                      <span className="tsf-bar-val fw-mono">{cnt}</span>
                    </div>
                  ))}
                </div></details>
              )}

              <div className="tsf-health-header"><strong>Search results ({filteredEvents.length.toLocaleString()})</strong></div>
              <DataTable
                columns={EVENT_COLUMNS}
                rows={filteredEvents.slice((page - 1) * 100, page * 100)}
                rowKey={(row, idx) => `${row.File}:${row.Line}:${idx}`}
                onRowClick={(row) => onOpenInExplorer(row.File, row.Line)}
              />
              <div className="tsf-pager"><Button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button><span>Page {page} / {Math.max(1, Math.ceil(filteredEvents.length / 100))}</span><Button type="button" disabled={page * 100 >= filteredEvents.length} onClick={() => setPage(page + 1)}>Next</Button></div>
            </section>
          )}
        </>
      ) : (
        <section className="fw-card">
          {!result ? (
            <p className="tsf-muted-note">Run Event Search in the first tab to collect candidate events.</p>
          ) : (
            <div className="tsf-bundle-grid">
              <div>
                <h4 className="tsf-card-subtitle">Select evidence events ({selectedIndexes.length} selected)</h4>
                <div className="tsf-bundle-list">
                  {result.events.slice((bundlePage - 1) * 100, bundlePage * 100).map((ev, localIdx) => {
                    const idx = (bundlePage - 1) * 100 + localIdx
                    return (
                    <label key={`${ev.File}:${ev.Line}:${idx}`} className="tsf-bundle-item">
                      <input
                        type="checkbox"
                        checked={selectedIndexes.includes(idx)}
                        onChange={() => toggleEvidenceIndex(idx)}
                      />
                      <span className="fw-mono">{ev.File}:{ev.Line} — {ev.Text.slice(0, 100)}</span>
                    </label>
                  )})}
                </div>
                <div className="tsf-pager"><Button type="button" disabled={bundlePage <= 1} onClick={() => setBundlePage(bundlePage - 1)}>Previous</Button><span>Page {bundlePage} / {Math.max(1, Math.ceil(result.events.length / 100))}</span><Button type="button" disabled={bundlePage * 100 >= result.events.length} onClick={() => setBundlePage(bundlePage + 1)}>Next</Button></div>
              </div>

              <div className="tsf-bundle-compose">
                <label className="tsf-field">
                  <span>Incident summary (your assessment)</span>
                  <textarea
                    rows={4}
                    value={summary}
                    placeholder="Summarize symptoms, affected endpoints, and timeframe…"
                    onChange={(e) => setSummary(e.target.value)}
                  />
                </label>
                <AlertBox tone="warn" title="Manual Review Required">
                  Review and manually redact confidential information before sharing. No automatic redaction guarantee.
                </AlertBox>
                <label className="tsf-field">
                  <span>Evidence preview</span>
                  <textarea rows={10} readOnly value={bundleText} />
                </label>
                <div>
                  <Button type="button" variant="primary" disabled={!bundleText.trim()} onClick={() => void handleDownloadBundle()}>
                    Download evidence text (tac_evidence.txt)
                  </Button>
                </div>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  )
}
