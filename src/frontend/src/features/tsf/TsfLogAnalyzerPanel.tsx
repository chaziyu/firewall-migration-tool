import { useEffect, useMemo, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import { getDesktopApi, openFileWithDesktopApi, saveBlobWithFallback } from '../../utils/desktop'
import { downloadCsvRows } from '../report/reportPresentation'
import {
  analyzeTsfLogFile,
  analyzeUploadedDiagnosticFile,
  exportTsfLogReport,
  fetchTsfFileList,
  fetchTsfLogRows,
} from './tsfApi'
import type { TsfLogAnalyzeResponse, TsfLogRowsResponse } from './types'

type LogTab = 'overview' | 'timeline' | 'vpn' | 'findings' | 'connections' | 'raw'

const TSF_COLUMN_WIDTHS: Record<string, number> = {
  File: 180,
  Timestamp: 165,
  Level: 80,
  Category: 100,
  Event: 280,
  State: 120,
  Source: 130,
  Destination: 130,
  Session: 110,
  Trace: 110,
  Line: 70,
}

function dynamicColumns(rows: Record<string, unknown>[], preferred?: string[]): DataTableColumn<Record<string, unknown>>[] {
  const keys = preferred ?? (rows[0] ? Object.keys(rows[0]) : [])
  return keys.map((key) => ({
    key,
    label: key,
    widthPx: TSF_COLUMN_WIDTHS[key] ?? 140,
    mono: /File|Line|Timestamp|Trace|Source|Destination|Endpoint|Evidence|Connected|Disconnected/i.test(key),
    sortable: true,
  }))
}

export function TsfLogAnalyzerPanel({ sessionId }: { sessionId: string }) {
  const [tsfFiles, setTsfFiles] = useState<string[]>([])
  const [selectedTsfPath, setSelectedTsfPath] = useState('')
  const [standaloneFile, setStandaloneFile] = useState<File | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [analysis, setAnalysis] = useState<TsfLogAnalyzeResponse | null>(null)

  const [selectedCategories, setSelectedCategories] = useState<string[]>([])
  const [selectedLevels, setSelectedLevels] = useState<string[]>([])
  const [filterQuery, setFilterQuery] = useState('')
  const [activeTab, setActiveTab] = useState<LogTab>('overview')

  const [timelinePage, setTimelinePage] = useState(1)
  const [rawPage, setRawPage] = useState(1)
  const [pagedData, setPagedData] = useState<TsfLogRowsResponse | null>(null)
  const [selectedConversationIdx, setSelectedConversationIdx] = useState(0)
  const [selectedTraceIdx, setSelectedTraceIdx] = useState(0)

  const [reportCustomer, setReportCustomer] = useState('')
  const [reportFmt, setReportFmt] = useState<'excel' | 'word' | 'pdf'>('excel')
  const [exporting, setExporting] = useState(false)
  const [dlStatus, setDlStatus] = useState('')

  useEffect(() => {
    let active = true
    void fetchTsfFileList(sessionId)
      .then((res) => {
        if (active) setTsfFiles(res.files)
      })
      .catch(() => { /* optional file list */ })
    return () => { active = false }
  }, [sessionId])

  async function handleAnalyze() {
    setError(null)
    if (!standaloneFile && !selectedTsfPath) {
      setError('Select a TSF file or upload a standalone diagnostic log/archive.')
      return
    }
    setLoading(true)
    try {
      const res = standaloneFile
        ? await analyzeUploadedDiagnosticFile(standaloneFile, sessionId)
        : await analyzeTsfLogFile(sessionId, selectedTsfPath)
      setAnalysis(res)
      setSelectedCategories(res.categories)
      setSelectedLevels(res.levels)
      setFilterQuery('')
      setTimelinePage(1)
      setRawPage(1)
      setPagedData(null)
      setSelectedConversationIdx(0)
      setSelectedTraceIdx(0)
      setActiveTab('overview')
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to analyze diagnostic log.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!analysis) return
    let active = true
    const view = activeTab === 'raw' ? 'raw' : 'timeline'
    const page = activeTab === 'raw' ? rawPage : timelinePage
    void fetchTsfLogRows(analysis.scan_id, {
      view,
      page,
      categories: selectedCategories,
      levels: selectedLevels,
      query: filterQuery,
    })
      .then((res) => {
        if (active) setPagedData(res)
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load filtered log rows.')
      })
    return () => { active = false }
  }, [analysis, activeTab, timelinePage, rawPage, selectedCategories, selectedLevels, filterQuery])

  const effectiveFindings = pagedData?.findings ?? analysis?.findings ?? []
  const effectiveGrouped = pagedData?.grouped_observations ?? analysis?.grouped_observations ?? []
  const effectiveTraces = pagedData?.trace_groups ?? analysis?.trace_groups ?? []
  const effectiveStages = pagedData?.vpn_stages ?? analysis?.vpn_stages ?? []
  const effectiveCaptures = pagedData?.capture_summary ?? analysis?.capture_summary ?? []
  const effectiveTunnels = pagedData?.tunnel_summary ?? analysis?.tunnel_summary ?? []
  const effectiveChecks = pagedData?.review_checks ?? analysis?.review_checks ?? []
  const effectiveConversations = pagedData?.conversations ?? analysis?.conversations ?? []
  const effectiveCategories = useMemo(
    () => pagedData?.category_counts ?? analysis?.category_counts ?? [],
    [pagedData?.category_counts, analysis?.category_counts],
  )

  const maxCatCount = useMemo(
    () => Math.max(1, ...effectiveCategories.map((c) => c.count)),
    [effectiveCategories],
  )

  const timelineCols = useMemo(
    () => dynamicColumns([], ['File', 'Timestamp', 'Level', 'Category', 'Event', 'State', 'Source', 'Destination', 'Session', 'Trace', 'Line']),
    [],
  )

  async function handleExportReport() {
    if (!analysis) return
    setExporting(true)
    setDlStatus('')
    setError(null)
    try {
      const blob = await exportTsfLogReport(analysis.scan_id, reportFmt, reportCustomer, {
        categories: selectedCategories,
        levels: selectedLevels,
        query: filterQuery,
      })
      const ext = reportFmt === 'excel' ? 'xlsx' : reportFmt === 'word' ? 'docx' : 'pdf'
      const saved = await saveBlobWithFallback(blob, `diagnostic_report.${ext}`)
      if (saved.status === 'saved') setDlStatus(`Saved: ${saved.path || saved.filename}`)
      else if (saved.status === 'downloaded') setDlStatus(`Download started: ${saved.filename}`)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Diagnostic report export failed.')
    } finally {
      setExporting(false)
    }
  }

  const activeConv = effectiveConversations[selectedConversationIdx] ?? effectiveConversations[0] ?? null
  const activeTrace = effectiveTraces[selectedTraceIdx] ?? effectiveTraces[0] ?? null
  const traceEvents = useMemo(() => {
    if (!activeTrace || !analysis) return []
    const srcRows = (pagedData?.rows ?? analysis.timeline_preview) as Record<string, unknown>[]
    return srcRows.filter((r) => r.File === activeTrace.File && r.Trace === activeTrace.Trace).slice(0, 100)
  }, [activeTrace, analysis, pagedData])

  return (
    <div className="tsf-subpanel">
      <section className="fw-card" aria-label="Diagnostic log workspace">
        <div className="fw-sim-header">
          <div>
            <h3 className="fw-sim-title">Diagnostic Log Analyzer &amp; Connection Visualization</h3>
            <p className="fw-sim-subtitle">
              Offline evidence review. Select a file inside this TSF archive or upload a standalone log/bundle (.txt, .log, .csv, .out, .zip, .tar, .tgz, .gz).
            </p>
          </div>
        </div>

        <div className="tsf-form-row">
          <label className="tsf-field tsf-field-grow">
            <span>Select TSF file</span>
            <select
              value={selectedTsfPath}
              onChange={(e) => {
                setSelectedTsfPath(e.target.value)
                if (e.target.value) setStandaloneFile(null)
              }}
            >
              <option value="">-- Choose a file from TSF --</option>
              {tsfFiles.map((path) => (
                <option key={path} value={path}>{path}</option>
              ))}
            </select>
          </label>
          <label className="tsf-field">
            <span>Or upload standalone diagnostic file</span>
            <input
              type="file"
              accept=".txt,.log,.csv,.out,.zip,.tar,.tgz,.gz"
              onClick={(event) => {
                if (!getDesktopApi()?.ipc_call) return
                event.preventDefault()
                void openFileWithDesktopApi('.txt,.log,.csv,.out,.zip,.tar,.tgz,.gz').then((selected) => {
                  if (selected) {
                    setStandaloneFile(selected)
                    setSelectedTsfPath('')
                  }
                }).catch((cause) => setError(cause instanceof Error ? cause.message : 'Could not select diagnostic file'))
              }}
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null
                setStandaloneFile(f)
                if (f) setSelectedTsfPath('')
              }}
            />
          </label>
          <div className="tsf-field-action">
            <Button type="button" variant="primary" disabled={loading} onClick={() => void handleAnalyze()}>
              {loading ? 'Analyzing…' : 'Analyze log'}
            </Button>
          </div>
        </div>
        <p className="tsf-muted-note">
          Credential masking is best effort; review exports before sharing.
        </p>
      </section>

      {error && <ErrorBanner message={error} />}
      {dlStatus && <Toast message={dlStatus} onDismiss={() => setDlStatus('')} />}

      {analysis && (
        <>
          {analysis.limited && (
            <AlertBox tone="warn" title="Partial Scan">
              Input limit (32 MiB / 50,000 rows) or binary/oversized line encountered. Results are partial.
            </AlertBox>
          )}

          <section className="fw-card">
            <div className="tsf-metric-strip">
              <div className="tsf-metric-box">
                <span>Parsed lines</span>
                <strong>{analysis.total_rows.toLocaleString()}</strong>
              </div>
              <div className="tsf-metric-box">
                <span>Source files</span>
                <strong>{analysis.source_files.length.toLocaleString()}</strong>
              </div>
              <div className="tsf-metric-box">
                <span>Categories</span>
                <strong>{analysis.categories.length.toLocaleString()}</strong>
              </div>
            </div>

            <div className="tsf-filter-toolbar">
              <div className="tsf-pill-group" role="group" aria-label="Filter categories">
                {analysis.categories.map((cat) => {
                  const active = selectedCategories.includes(cat)
                  return (
                    <button
                      key={cat}
                      type="button"
                      className={`tsf-pill-btn${active ? ' active' : ''}`}
                      onClick={() => {
                        setTimelinePage(1)
                        setRawPage(1)
                        setSelectedCategories((prev) =>
                          prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
                        )
                      }}
                    >
                      {cat}
                    </button>
                  )
                })}
              </div>
              <div className="tsf-pill-group" role="group" aria-label="Filter severity">
                {analysis.levels.map((lvl) => {
                  const active = selectedLevels.includes(lvl)
                  return (
                    <button
                      key={lvl}
                      type="button"
                      className={`tsf-pill-btn${active ? ' active' : ''}`}
                      onClick={() => {
                        setTimelinePage(1)
                        setRawPage(1)
                        setSelectedLevels((prev) =>
                          prev.includes(lvl) ? prev.filter((l) => l !== lvl) : [...prev, lvl],
                        )
                      }}
                    >
                      {lvl}
                    </button>
                  )
                })}
              </div>
              <label className="tsf-field tsf-field-grow">
                <span>Search event or raw evidence</span>
                <input
                  type="search"
                  placeholder="Search original log text…"
                  value={filterQuery}
                  onChange={(e) => {
                    setTimelinePage(1)
                    setRawPage(1)
                    setFilterQuery(e.target.value)
                  }}
                />
              </label>
            </div>

            <nav className="report-object-tabs fw-tablist" role="tablist" aria-label="Log Analyzer views" onKeyDown={tabKeyboard}>
              {([
                ['overview', 'Overview'],
                ['timeline', 'Event timeline'],
                ['vpn', 'VPN sessions'],
                ['findings', 'Diagnostic findings'],
                ['connections', 'Connection visualization'],
                ['raw', 'Original evidence'],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === key}
                  className={`fw-tab-btn${activeTab === key ? ' active' : ''}`}
                  onClick={() => setActiveTab(key)}
                >
                  {label}
                </button>
              ))}
            </nav>

            <div style={{ marginTop: 12 }}>
              {activeTab === 'overview' && (
                <div>
                  {effectiveCategories.length === 0 ? (
                    <p className="tsf-muted-note">No events match the current filters.</p>
                  ) : (
                    <div className="tsf-bar-list">
                      {effectiveCategories.map((c) => (
                        <div key={c.category} className="tsf-bar-row">
                          <span className="tsf-bar-label">{c.category}</span>
                          <div className="tsf-bar-track">
                            <div className="tsf-bar-fill tsf-bar-info" style={{ width: `${Math.round((c.count / maxCatCount) * 100)}%` }} />
                          </div>
                          <span className="tsf-bar-val fw-mono">{c.count.toLocaleString()}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="tsf-muted-note" style={{ marginTop: 8 }}>
                    Categories are format/keyword hints, not confirmed diagnoses.
                  </p>
                </div>
              )}

              {activeTab === 'timeline' && (
                <div>
                  <DataTable
                    columns={timelineCols}
                    rows={pagedData?.rows ?? analysis.timeline_preview}
                    rowKey={(row, idx) => `${row.File}:${row.Line}:${idx}`}
                  />
                  {pagedData && pagedData.total_pages > 1 && (
                    <div className="tsf-pager" style={{ marginTop: 8 }}>
                      <Button type="button" disabled={timelinePage <= 1} onClick={() => setTimelinePage(timelinePage - 1)}>
                        ← Previous
                      </Button>
                      <span className="tsf-pager-info">
                        Page {pagedData.page} / {pagedData.total_pages} · {pagedData.total_filtered.toLocaleString()} rows
                      </span>
                      <Button type="button" disabled={timelinePage >= pagedData.total_pages} onClick={() => setTimelinePage(timelinePage + 1)}>
                        Next →
                      </Button>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'vpn' && (
                <div>
                  <p className="tsf-muted-note" style={{ marginBottom: 8 }}>
                    Completed connection pairs in the parsed input; overlapping connections cannot be distinguished reliably.
                  </p>
                  <DataTable
                    columns={dynamicColumns(analysis.vpn_sessions)}
                    rows={analysis.vpn_sessions}
                    rowKey={(row, idx) => `${row.File}:${row.Tunnel}:${idx}`}
                    emptyMessage="No complete SSL VPN status pairs found."
                  />
                </div>
              )}

              {activeTab === 'findings' && (
                <div className="tsf-findings-stack">
                  <div className="fw-sim-header">
                    <p className="tsf-muted-note" style={{ margin: 0 }}>
                      Matched observations: <strong>{effectiveFindings.length}</strong> (explicit text indicators only; not confirmed root causes).
                    </p>
                    {effectiveFindings.length > 0 && (
                      <Button
                        type="button"
                        variant="secondary"
                        className="button-compact"
                        onClick={() => downloadCsvRows(Object.keys(effectiveFindings[0]), effectiveFindings, 'diagnostic_findings.csv')}
                      >
                        ⬇ Export Observations CSV
                      </Button>
                    )}
                  </div>

                  <DataTable
                    columns={dynamicColumns(effectiveFindings)}
                    rows={effectiveFindings}
                    rowKey={(r, idx) => `${r.File}:${r.Line}:${idx}`}
                    emptyMessage="No supported diagnostic indicators matched."
                  />

                  <details className="tsf-accordion" open>
                    <summary>Grouped diagnostic observations ({effectiveGrouped.length})</summary>
                    <DataTable
                      columns={dynamicColumns(effectiveGrouped)}
                      rows={effectiveGrouped}
                      rowKey={(r, idx) => `${r.File}:${r.Observation}:${idx}`}
                      emptyMessage="No grouped observations."
                    />
                  </details>

                  <details className="tsf-accordion">
                    <summary>VPN &amp; service stage timeline ({effectiveStages.length})</summary>
                    <DataTable
                      columns={dynamicColumns(effectiveStages)}
                      rows={effectiveStages}
                      rowKey={(r, idx) => `${r.File}:${r.Line}:${idx}`}
                      emptyMessage="No supported stage messages found."
                    />
                  </details>

                  <details className="tsf-accordion">
                    <summary>Protocol, tunnel &amp; investigation checks</summary>
                    <div className="tsf-subpanel" style={{ marginTop: 8 }}>
                      <h5 className="tsf-card-subtitle">Packet capture protocol hints</h5>
                      <DataTable columns={dynamicColumns(effectiveCaptures)} rows={effectiveCaptures} rowKey={(r, i) => `${r.File}:${i}`} emptyMessage="No capture hints." />
                      <h5 className="tsf-card-subtitle">IPsec SA counters</h5>
                      <DataTable columns={dynamicColumns(effectiveTunnels)} rows={effectiveTunnels} rowKey={(r, i) => `${r.File}:${r.Line}:${i}`} emptyMessage="No SA counters." />
                      <h5 className="tsf-card-subtitle">Suggested investigation checks</h5>
                      <DataTable columns={dynamicColumns(effectiveChecks)} rows={effectiveChecks} rowKey={(r, i) => `${r.Observation}:${i}`} emptyMessage="No investigation checks triggered." />
                    </div>
                  </details>
                </div>
              )}

              {activeTab === 'connections' && (
                <div className="tsf-findings-stack">
                  <p className="tsf-muted-note">
                    IPv4 TCP text captures only. Grouped by endpoint pair and file; NAT or reused ports can prevent reliable reconstruction.
                  </p>
                  <DataTable
                    columns={dynamicColumns([], ['File', 'Endpoint A', 'Endpoint B', 'Observed lines', 'State'])}
                    rows={effectiveConversations.map((g) => ({
                      File: g.File,
                      'Endpoint A': g['Endpoint A'],
                      'Endpoint B': g['Endpoint B'],
                      'Observed lines': g['Observed lines'],
                      State: g.State,
                    }))}
                    rowKey={(r, idx) => `${r.File}:${r['Endpoint A']}:${r['Endpoint B']}:${idx}`}
                    onRowClick={(_r, idx) => setSelectedConversationIdx(idx)}
                    emptyMessage="No supported TCP capture lines found."
                  />

                  {activeConv && (
                    <div className="tsf-conn-card">
                      <div className="tsf-conn-endpoints">
                        <div>
                          <span className="tsf-muted-note">Endpoint A</span>
                          <div className="fw-mono">{activeConv['Endpoint A']}</div>
                        </div>
                        <span className="fw-badge fw-badge-info">{activeConv.State}</span>
                        <div style={{ textAlign: 'right' }}>
                          <span className="tsf-muted-note">Endpoint B</span>
                          <div className="fw-mono">{activeConv['Endpoint B']}</div>
                        </div>
                      </div>
                      <div className="tsf-conn-seq">
                        {activeConv.Events.map((ev, idx) => {
                          const forward = ev.Source === activeConv['Endpoint A']
                          return (
                            <div key={`${ev.Line}:${idx}`} className={`tsf-conn-row ${forward ? 'fwd' : 'rev'}`}>
                              <span className="fw-mono">{forward ? '→' : '←'} {ev.Flags}</span>
                              <span className="tsf-muted-note fw-mono">Line {ev.Line}</span>
                            </div>
                          )
                        })}
                      </div>
                    </div>
                  )}

                  {effectiveTraces.length > 0 && (
                    <div className="tsf-conn-card">
                      <div className="tsf-form-row">
                        <label className="tsf-field tsf-field-grow">
                          <span>Debug flow trace group</span>
                          <select
                            value={selectedTraceIdx}
                            onChange={(e) => setSelectedTraceIdx(Number(e.target.value))}
                          >
                            {effectiveTraces.map((tr, i) => (
                              <option key={`${tr.File}:${tr.Trace}:${i}`} value={i}>
                                {String(tr.File)} | {String(tr.Trace)} ({String(tr.Events)} events)
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      <div className="tsf-conn-seq">
                        {traceEvents.map((ev, idx) => (
                          <div key={`${String(ev.Line)}:${idx}`} className="tsf-conn-row">
                            <span className="fw-mono">↓ Line {String(ev.Line)}: {String(ev.Event)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'raw' && (
                <div>
                  <div className="tsf-context-list">
                    {((pagedData?.rows ?? analysis.raw_preview) as Record<string, unknown>[]).map((r, idx) => (
                      <details key={`${String(r.File)}:${String(r.Line)}:${idx}`} className="tsf-context-card">
                        <summary className="tsf-context-summary fw-mono">
                          {String(r.File)}:{String(r.Line)} | {String(r.Event || '').slice(0, 120)}
                        </summary>
                        <pre className="tsf-context-pre">{String(r.Text || '')}</pre>
                      </details>
                    ))}
                  </div>
                  {pagedData && pagedData.total_pages > 1 && (
                    <div className="tsf-pager" style={{ marginTop: 8 }}>
                      <Button type="button" disabled={rawPage <= 1} onClick={() => setRawPage(rawPage - 1)}>
                        ← Previous
                      </Button>
                      <span className="tsf-pager-info">Page {pagedData.page} / {pagedData.total_pages}</span>
                      <Button type="button" disabled={rawPage >= pagedData.total_pages} onClick={() => setRawPage(rawPage + 1)}>
                        Next →
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>

          <section className="fw-card" aria-label="Export diagnostic report">
            <h4 className="tsf-card-subtitle">Diagnostic Report Export</h4>
            <div className="tsf-form-row">
              <label className="tsf-field tsf-field-grow">
                <span>Site / case reference</span>
                <input type="text" value={reportCustomer} onChange={(e) => setReportCustomer(e.target.value)} />
              </label>
              <label className="tsf-field">
                <span>Format</span>
                <select value={reportFmt} onChange={(e) => setReportFmt(e.target.value as 'excel' | 'word' | 'pdf')}>
                  <option value="excel">Excel (.xlsx)</option>
                  <option value="word">Word (.docx)</option>
                  <option value="pdf">PDF (.pdf)</option>
                </select>
              </label>
              <div className="tsf-field-action">
                <Button type="button" variant="primary" disabled={exporting} onClick={() => void handleExportReport()}>
                  {exporting ? 'Preparing…' : 'Download Diagnostic Report'}
                </Button>
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  )
}
