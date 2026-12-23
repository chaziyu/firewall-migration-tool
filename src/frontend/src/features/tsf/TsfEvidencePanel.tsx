import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { TabBar } from '../../components/templates/TabBar'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { downloadCsvRows } from '../report/presentation/columns'
import { exportTsfTacReport, preflightTsfEvidence, searchTsfEvents, type TsfTacFormat,
  type TsfTacContent, type TsfEvidencePreflight } from './tsfApi'
import type { TsfEventRow, TsfEventsSearchResponse } from './types'
import { evidenceKey, MAX_EVIDENCE_ITEMS, type TsfInvestigation } from './hooks/useTsfInvestigation'

const STANDARD_LEVELS = ['critical', 'high', 'medium', 'low', 'informational', 'error', 'warning', 'warn', 'info', 'debug', 'unknown']

function levelLabel(row: TsfEventRow) {
  const level = row['Level hint']
  return row['Level source'] === 'unknown' ? 'Unknown' : `${level} (${row['Level source']})`
}

export function TsfEvidencePanel({
  sessionId,
  onOpenInExplorer,
  investigation,
  onInvestigateAround,
  initialSearch,
}: {
  sessionId: string
  investigation: TsfInvestigation
  onInvestigateAround?: (stamp: string, minutes: number) => void
  initialSearch?: { path: string; query: string } | null
  onOpenInExplorer: (relPath: string, lineNo: number) => void
}) {
  const [bundlePage, setBundlePage] = useState(1)
  const [subTab, setSubTab] = useState<'events' | 'bundle'>('events')
  const { pathFilter, setPathFilter, query, setQuery } = investigation
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<TsfEventsSearchResponse | null>(null)

  const [selectedLevels, setSelectedLevels] = useState<string[] | null>(null)
  const [fromTs, setFromTs] = useState('')
  const [toTs, setToTs] = useState('')
  const { evidence, summary, setSummary, toggleEvidence } = investigation
  const [dlStatus, setDlStatus] = useState('')
  const [reportStart, setReportStart] = useState('')
  const [reportEnd, setReportEnd] = useState('')
  const [reportFindings, setReportFindings] = useState('')
  const [reportSteps, setReportSteps] = useState('')
  const [exporting, setExporting] = useState(false)
  const [reportContent, setReportContent] = useState<TsfTacContent>('bundle')
  const [preflight, setPreflight] = useState<{ signature: string; data: TsfEvidencePreflight } | null>(null)
  const [verifying, setVerifying] = useState(false)
  const verifyRequest = useRef<AbortController | null>(null)
  const references = useMemo(() => evidence.map(row => ({ file: row.File, line: row.Line, end_line: row.EndLine })), [evidence])
  const signature = JSON.stringify(references)
  const verified = preflight?.signature === signature ? preflight.data : null
  useEffect(() => {
    verifyRequest.current?.abort()
    return () => verifyRequest.current?.abort()
  }, [signature])
  const [exportError, setExportError] = useState('')
  const exportRequest = useRef<AbortController | null>(null)
  const [detail, setDetail] = useState<TsfEventRow | null>(null)
  const detailHeading = useRef<HTMLHeadingElement>(null)
  const detailOpener = useRef<HTMLButtonElement | null>(null)
  const request = useRef<AbortController | null>(null)
  const [history, setHistory] = useState<string[]>([])
  const [pageCursor, setPageCursor] = useState('')

  useEffect(() => () => { request.current?.abort(); exportRequest.current?.abort() }, [])

  useEffect(() => {
    if (detail) detailHeading.current?.focus()
  }, [detail])

  async function handleSearch(event: FormEvent) {
    event.preventDefault()
    const ok = await runSearch(pathFilter, query, { from_ts: fromTs, to_ts: toTs, levels: selectedLevels })
    if (ok) { setHistory([]); setPageCursor('') }
  }

  const runSearch = useCallback(async (path: string, terms: string, filters: { from_ts: string; to_ts: string; levels: string[] | null; cursor?: string }) => {
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setLoading(true)
    setError(null)
    try {
      const res = await searchTsfEvents(sessionId, path, terms, filters, controller.signal)
      if (controller.signal.aborted) return false
      setResult(res)
      setBundlePage(1)
      setDetail(null)
      return true
    } catch (err: unknown) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Event search failed.')
      return false
    } finally {
      if (request.current === controller) setLoading(false)
    }
  }, [sessionId])

  useEffect(() => {
    if (initialSearch) void runSearch(initialSearch.path, initialSearch.query, { from_ts: '', to_ts: '', levels: null })
  }, [initialSearch, runSearch])

  async function navigateBatch(cursor: string, back: boolean) {
    if (!result) return
    const { path_filter, query: terms, from_ts, to_ts, levels } = result.filters
    const ok = await runSearch(path_filter, terms, { from_ts, to_ts, levels, ...(cursor ? { cursor } : {}) })
    if (!ok) return
    setHistory(previous => back ? previous.slice(0, -1) : [...previous.slice(-19), pageCursor])
    setPageCursor(cursor)
  }

  const levelOptions = useMemo(
    () => [...new Set([...STANDARD_LEVELS, ...(result?.levels ?? []), ...(selectedLevels ?? [])])],
    [result, selectedLevels],
  )

  const hourlyBars = useMemo(() => {
    const counts = new Map<string, number>()
    for (const row of result?.events ?? []) {
      if (row.Timestamp) {
        const hr = row.Timestamp.slice(0, 13)
        counts.set(hr, (counts.get(hr) ?? 0) + 1)
      }
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [result])

  const maxHourCount = useMemo(
    () => Math.max(1, ...hourlyBars.map(([, c]) => c)),
    [hourlyBars],
  )

  const bundleText = useMemo(() => {
    const header = summary.trim()
    const body = evidence.map(r => [r.File + ':' + r.Line + (r.EndLine && r.EndLine > r.Line ? '-' + r.EndLine : ''), r.Context || r.Text].join('\n')).join('\n\n')
    return [header, body].filter(Boolean).join('\n\n')
  }, [evidence, summary])

  function toggleLevel(level: string) {
    setSelectedLevels((prev) => {
      const current = prev ?? levelOptions
      const next = current.includes(level) ? current.filter((item) => item !== level) : [...current, level]
      return levelOptions.every((item) => next.includes(item)) ? null : next
    })
  }

  const eventColumns: DataTableColumn<TsfEventRow>[] = [
    { key: 'Timestamp', label: 'Timestamp', mono: true, widthPx: 155 },
    { key: 'Level hint', label: 'Severity', widthPx: 135, cellText: levelLabel },
    { key: 'File', label: 'Source path', mono: true, widthPx: 230 },
    { key: 'Line', label: 'Line', mono: true, widthPx: 60 },
    { key: 'Text', label: 'Event', mono: true },
    {
      key: 'Details', label: 'Details', widthPx: 82,
      renderCell: (row) => (
        <button type="button" className="secondary-button button-compact tsf-event-detail-button"
          aria-label={`View event details for ${row.File}, line ${row.Line}`}
          onClick={(event) => { detailOpener.current = event.currentTarget; setDetail(row) }}>
          Details
        </button>
      ),
    },
  ]

  function isSelected(row: TsfEventRow) {
    return evidence.some(item => evidenceKey(item) === evidenceKey(row))
  }

  async function handleDownloadBundle(format: TsfTacFormat) {
    exportRequest.current?.abort()
    const controller = new AbortController()
    exportRequest.current = controller
    setExporting(true)
    setExportError('')
    setDlStatus('')
    try {
      const report = await exportTsfTacReport(sessionId, {
        format, content: reportContent, description: summary, findings: reportFindings, steps: reportSteps,
        start: reportStart, end: reportEnd,
        evidence: references,
      }, controller.signal)
      if (controller.signal.aborted) return
      const ext = { text: 'txt', excel: 'xlsx', word: 'docx', pdf: 'pdf' }[format]
      const saved = await saveBlobWithFallback(report, format === 'text' ? 'tac_evidence.txt' : `tac_investigation.${ext}`)
      if (saved.status === 'saved') setDlStatus(`Saved: ${saved.path || saved.filename}`)
      else if (saved.status === 'downloaded') setDlStatus(`Download started: ${saved.filename}`)
    } catch (cause) {
      if (!controller.signal.aborted) setExportError(cause instanceof Error ? cause.message : 'Report export failed.')
    } finally {
      if (!controller.signal.aborted) setExporting(false)
    }
  }

  async function verifyEvidence() {
    verifyRequest.current?.abort()
    const controller = new AbortController()
    verifyRequest.current = controller
    setPreflight(null)
    setVerifying(true)
    setExportError('')
    try {
      let data: TsfEvidencePreflight
      do {
        data = await preflightTsfEvidence(sessionId, references, controller.signal)
        if (controller.signal.aborted) return
        setPreflight({ signature, data })
        if (!data.complete && !data.bytes) throw new Error('Evidence verification could not progress.')
      } while (!data.complete)
    } catch (cause) {
      if (!controller.signal.aborted) setExportError(cause instanceof Error ? cause.message : 'Verification failed.')
    } finally {
      if (verifyRequest.current === controller) setVerifying(false)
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
            { id: 'bundle', label: `TAC Evidence Bundle (${evidence.length})` },
          ]}
        />
      </section>

      {error && <ErrorBanner message={error} />}
      {dlStatus && <Toast message={dlStatus} onDismiss={() => setDlStatus('')} />}

      {subTab === 'events' ? (
        <>
          <section className="tsf-section">
            <form className="tsf-event-form" onSubmit={(e) => void handleSearch(e)}>
              <div className="tsf-form-row">
                <label className="tsf-field">
                  <span>File path contains</span>
                  <input type="text" value={pathFilter} onChange={(e) => setPathFilter(e.target.value)} />
                </label>
                <label className="tsf-field tsf-field-grow">
                  <span>Keywords (comma separated)</span>
                  <input type="text" value={query} onChange={(e) => setQuery(e.target.value)} />
                </label>
                <label className="tsf-field">
                  <span>From (optional)</span>
                  <input type="datetime-local" step="1" value={fromTs} onChange={(e) => setFromTs(e.target.value)} />
                </label>
                <label className="tsf-field">
                  <span>To (optional)</span>
                  <input type="datetime-local" step="1" value={toTs} onChange={(e) => setToTs(e.target.value)} />
                </label>
                <div className="tsf-field-action">
                  <Button type="submit" variant="primary" disabled={loading}>
                    {loading ? 'Scanning…' : 'Search events'}
                  </Button>
                  {loading && <Button type="button" onClick={() => { request.current?.abort(); request.current = null; setLoading(false) }}>Cancel scan</Button>}
                </div>
              </div>
              <p className="tsf-muted-note">Times use the source clock. Bounds are inclusive. Events without a timestamp are excluded when a bound is set.</p>
              <details className="tsf-accordion">
                <summary>Severity filter ({selectedLevels === null ? 'all' : `${selectedLevels.length} selected`})</summary>
                <div className="tsf-event-levels">
                  <div className="tsf-pill-group" role="group" aria-label="Severity levels">
                    {levelOptions.map((level) => (
                      <button key={level} type="button" aria-pressed={selectedLevels === null || selectedLevels.includes(level)}
                        className={`tsf-pill-btn${selectedLevels === null || selectedLevels.includes(level) ? ' active' : ''}`}
                        onClick={() => toggleLevel(level)}>{level}</button>
                    ))}
                  </div>
                  <div className="tsf-pill-group">
                    <button type="button" className="secondary-button button-compact" onClick={() => setSelectedLevels(null)}>All levels</button>
                    <button type="button" className="secondary-button button-compact" onClick={() => setSelectedLevels([])}>Clear levels</button>
                  </div>
                  <p className="tsf-muted-note">Levels include verified severity and text hints. Selecting specific levels excludes unlisted levels. Clear levels selects no events. Search to apply changes.</p>
                </div>
              </details>
            </form>
          </section>

          {result && (
            <section className="tsf-section">
              <p className="tsf-muted-note">
                Applied search · Path: {result.filters.path_filter || 'all files'} · Keywords: {result.filters.query} ·
                {' '}From: {result.filters.from_ts || 'any time'} · To: {result.filters.to_ts || 'any time'} ·
                {' '}Levels: {result.filters.levels === null ? 'all' : result.filters.levels.join(', ') || 'none'}
              </p>
              <p className="tsf-muted-note">
                Verified severity comes from a recognized system log column. Hints are keyword matches. Other levels are unknown.
              </p>
              {result.stats.stop_reason === 'result_limit' || result.stats.stop_reason === 'byte_limit' ? (
                <AlertBox tone="warn" title="Partial scan">
                  {result.stats.stop_reason === 'result_limit'
                    ? `Search stopped at the ${result.stats.max_results.toLocaleString()} matching-event limit.`
                    : `Search stopped at the ${Math.round(result.stats.max_bytes / 1024 / 1024)} MiB scan limit.`}
                  {' '}Results and CSV include only collected events within the applied filters. Narrow the path, date or level to search further.
                </AlertBox>
              ) : result.stats.stop_reason === 'no_levels' ? (
                <p className="tsf-muted-note">No levels selected. No files were scanned.</p>
              ) : null}
              {(result.stats.skipped > 0 || result.stats.long_lines > 0) && (
                <AlertBox tone="warn" title="Skipped evidence">
                  {result.stats.skipped.toLocaleString()} files were skipped and {result.stats.long_lines.toLocaleString()} oversized lines were skipped.
                  {' '}Binary or unreadable files may be included in the file count.
                </AlertBox>
              )}
              <p className="tsf-muted-note">
                Scanned {result.stats.files.toLocaleString()} text files · {(result.stats.bytes / 1024 / 1024).toFixed(1)} MiB scanned.
                {Boolean(result.stats.checkpoint_bytes) && <> · {((result.stats.checkpoint_bytes ?? 0) / 1024 / 1024).toFixed(1)} MiB skipped using verified time ranges.</>}
                {' '}Limits are {result.stats.max_results.toLocaleString()} matches and {Math.round(result.stats.max_bytes / 1024 / 1024)} MiB.
              </p>

              <div className="tsf-filter-toolbar">
                <div className="tsf-field-action">
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
                    disabled={!result.events.length}
                    onClick={() => downloadCsvRows(['Timestamp', 'Level hint', 'Level source', 'File', 'Line', 'Text', 'Context'], result.events, 'events.csv')}
                  >
                    Export CSV ({result.events.length})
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

              <div className="tsf-health-header"><strong>Search results ({result.events.length.toLocaleString()})</strong></div>
              {(result.continuation || history.length > 0) && <div className="tsf-pager">
                <Button type="button" disabled={loading || !history.length} onClick={() => void navigateBatch(history[history.length - 1], true)}>Previous batch</Button>
                <Button type="button" disabled={loading || !result.continuation} onClick={() => result.continuation && void navigateBatch(result.continuation, false)}>Continue scan</Button>
              </div>}
              {detail && (
                <section className="tsf-event-details" aria-label="Event details">
                  <h4 ref={detailHeading} tabIndex={-1}>Event details</h4>
                  <p>{detail.Timestamp || 'Unknown timestamp'} · {levelLabel(detail)}</p>
                  <p className="fw-mono tsf-event-path">{detail.File}:{detail.Line}</p>
                  <div className="tsf-pill-group">
                    <Button type="button" disabled={!isSelected(detail) && evidence.length >= MAX_EVIDENCE_ITEMS} onClick={() => toggleEvidence(detail)}>{isSelected(detail) ? 'Remove from evidence' : 'Add to evidence'}</Button>
                    <Button type="button" onClick={() => onOpenInExplorer(detail.File, detail.Line)}>Open source at line {detail.Line}</Button>
                    {detail.Timestamp && onInvestigateAround && [5, 15, 30].map(minutes => <Button type="button" key={minutes}
                      onClick={() => onInvestigateAround(detail.Timestamp, minutes)}>Investigate +/-{minutes} min</Button>)}
                    <Button type="button" onClick={() => { setDetail(null); detailOpener.current?.focus() }}>Close details</Button>
                  </div>
                  <strong>Event</strong>
                  <pre tabIndex={0} role="region" aria-label="Full event">{detail.Text}</pre>
                  <strong>Source context excerpts</strong>
                  <pre tabIndex={0} role="region" aria-label="Source context excerpts">{detail.Context || 'No context available.'}</pre>
                  <p className="tsf-muted-note">Credential masking is best effort. Review evidence before sharing.</p>
                </section>
              )}
              <DataTable
                columns={eventColumns}
                rows={result.events}
                rowKey={(row, idx) => `${row.File}:${row.Line}:${idx}`}
                resetKey={result}
                flowPageSize={50}
                ariaLabel="Event search results"
                wrapClassName="tsf-event-table"
              />
            </section>
          )}
        </>
      ) : (
        <section className="fw-card">
            <div className="tsf-bundle-grid">
              <div>
                <h4 className="tsf-card-subtitle">Select evidence events ({evidence.length} selected)</h4>
                <div className="tsf-bundle-list">
                  {evidence.length === 0 && <p className="tsf-muted-note">Add events from search details to build the evidence bundle.</p>}
                  {evidence.slice((bundlePage - 1) * 100, bundlePage * 100).map(ev => {
                    return (
                    <label key={evidenceKey(ev)} className="tsf-bundle-item">
                      <input
                        type="checkbox"
                        checked
                        onChange={() => { toggleEvidence(ev); setBundlePage(1) }}
                      />
                      <span className="fw-mono">{ev.File}:{ev.Line} — {ev.Text.slice(0, 100)}</span>
                    </label>
                  )})}
                </div>
                <div className="tsf-pager"><Button type="button" disabled={bundlePage <= 1} onClick={() => setBundlePage(bundlePage - 1)}>Previous</Button><span>Page {bundlePage} / {Math.max(1, Math.ceil(evidence.length / 100))}</span><Button type="button" disabled={bundlePage * 100 >= evidence.length} onClick={() => setBundlePage(bundlePage + 1)}>Next</Button></div>
              </div>

              <div className="tsf-bundle-compose">
                <label className="tsf-field">
                  <span>Incident summary (your assessment)</span>
                  <textarea
                    rows={4}
                    maxLength={8000}
                    value={summary}
                    placeholder="Summarize symptoms, affected endpoints, and timeframe…"
                    onChange={(e) => setSummary(e.target.value)}
                  />
                </label>
                <div className="tsf-form-row">
                  <label className="tsf-field"><span>Investigation start source time</span>
                    <input type="datetime-local" value={reportStart} onChange={event => setReportStart(event.target.value)} /></label>
                  <label className="tsf-field"><span>Investigation end source time</span>
                    <input type="datetime-local" value={reportEnd} onChange={event => setReportEnd(event.target.value)} /></label>
                </div>
                <label className="tsf-field"><span>Engineer findings</span>
                  <textarea rows={3} maxLength={8000} value={reportFindings} onChange={event => setReportFindings(event.target.value)} /></label>
                <label className="tsf-field"><span>Suggested verification steps</span>
                  <textarea rows={3} maxLength={8000} value={reportSteps} onChange={event => setReportSteps(event.target.value)} /></label>
                <AlertBox tone="warn" title="Manual Review Required">
                  Review and manually redact confidential information before sharing. No automatic redaction guarantee.
                </AlertBox>
                <label className="tsf-field">
                  <span>Evidence preview</span>
                  <textarea rows={10} readOnly value={bundleText} />
                </label>
                <label className="tsf-field"><span>Report content</span>
                  <select value={reportContent} onChange={event => setReportContent(event.target.value as TsfTacContent)}>
                    <option value="bundle">TAC investigation bundle</option>
                    <option value="selected_evidence">Selected evidence</option>
                    <option value="investigation_timeline">Investigation timeline</option>
                  </select>
                </label>
                {evidence.length > 0 && <div className="tsf-pager">
                  <Button type="button" disabled={verifying} onClick={() => void verifyEvidence()}>Verify selected evidence</Button>
                  {verifying && <Button type="button" onClick={() => { verifyRequest.current?.abort(); setVerifying(false) }}>Cancel</Button>}
                  {verified && <p role="status">{verified.counts.verified} verified · {verified.counts.partial} partial ·
                    {' '}{verified.counts.unavailable} unavailable · {verified.counts.pending} pending</p>}
                  {verified?.complete && (verified.counts.partial > 0 || verified.counts.unavailable > 0) &&
                    <p role="alert">Some selected excerpts will be incomplete or omitted from the report.</p>}
                </div>}
                <div>
                  {(['text', 'excel', 'word', 'pdf'] as const).map(format =>
                    <Button key={format} type="button" variant={format === 'text' ? 'primary' : 'secondary'}
                      disabled={exporting || verifying || (evidence.length > 0 && !verified?.complete)
                        || (!bundleText.trim() && !reportFindings.trim() && !reportSteps.trim())}
                      onClick={() => void handleDownloadBundle(format)}>
                      {format === 'text' ? 'Download evidence text' : `Download ${format === 'pdf' ? 'PDF' : format === 'excel' ? 'Excel' : 'Word'} report`}
                    </Button>)}
                </div>
                {exportError && <ErrorBanner message={exportError} />}
              </div>
            </div>
        </section>
      )}
    </div>
  )
}
