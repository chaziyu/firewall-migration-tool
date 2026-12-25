import { useMemo, useState } from 'react'
import { FileUpload } from '../source/FileUpload'
import '../source/SourceConfiguration.css'
import { LoadingState } from '../../components/common/LoadingState'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { MetricGrid } from '../../components/templates/MetricGrid'
import { Toast } from '../../components/common/Toast'
import { TabBar } from '../../components/templates/TabBar'
import { downloadCsvRows } from '../report/presentation/columns'
import { useTsfLogAnalyzer } from './hooks/useTsfLogAnalyzer'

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

const COVERAGE_REASONS: Record<string, string> = {
  byte_limit: 'the 32 MiB limit', line_limit: 'the line limit', row_limit: 'the 50,000 event limit',
  binary: 'binary content', line_length: 'an oversized line', record_length: 'an oversized record',
  malformed_rows: 'malformed rows', unsupported_header: 'an unsupported table header',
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

export function TsfLogAnalyzerPanel({ sessionId, onOpenInExplorer }: {
  sessionId: string
  onOpenInExplorer: (path: string, line: number) => void
}) {
  const {
    tsfFiles,
    selectedTsfPath,
    setSelectedTsfPath,
    standaloneFile,
    setStandaloneFile,
    loading,
    error,
    analysis,
    windowStart,
    setWindowStart,
    windowEnd,
    analyzedWindow,
    setWindowEnd,
    selectedCategories,
    setSelectedCategories,
    selectedLevels,
    setSelectedLevels,
    filterQuery,
    setFilterQuery,
    activeTab,
    setActiveTab,
    timelinePage,
    setTimelinePage,
    rawPage,
    setRawPage,
    pagedData,
    setSelectedConversationIdx,
    selectedTraceIdx,
    setSelectedTraceIdx,
    reportCustomer,
    setReportCustomer,
    reportFmt,
    setReportFmt,
    reportContent,
    setReportContent,
    exporting,
    dlStatus,
    setDlStatus,
    handleAnalyze,
    clearAnalysis,
    handleExportReport,
    effectiveFindings,
    effectiveGrouped,
    effectiveTraces,
    effectiveStages,
    effectiveCaptures,
    effectiveTunnels,
    effectiveChecks,
    effectiveConversations,
    effectiveCategories,
    maxCatCount,
    activeConv,
    traceEvents,
  } = useTsfLogAnalyzer(sessionId)

  const [inputMode, setInputMode] = useState<'archive' | 'upload'>('archive')
  const [fileQuery, setFileQuery] = useState('')
  const archiveFiles = tsfFiles.filter(path => path === selectedTsfPath || path.toLowerCase().includes(fileQuery.toLowerCase()))

  const timelineCols = useMemo(() =>
    dynamicColumns([], ['File', 'Timestamp', 'Level', 'Category', 'Event', 'State', 'Source', 'Destination', 'Session', 'Trace', 'Line'])
      .map(col => col.key === 'File' && inputMode === 'archive' ? {
        ...col,
        renderCell: (row: Record<string, unknown>) => (
          <button type="button" className="text-button" onClick={() => onOpenInExplorer(String(row.File), Number(row.Line))}>
            {String(row.File)}
          </button>
        ),
      } : col),
  [inputMode, onOpenInExplorer])

  return (
    <div className="tsf-subpanel tsf-tool-panel">
      <section className="tsf-section" aria-label="Diagnostic log workspace">
        <p className="tsf-muted-note">Analyze offline diagnostic logs and connection evidence from the archive or a standalone file.</p>
        <div className="tsf-mode-group tsf-source-mode" role="group" aria-label="Diagnostic source">
          {(['archive', 'upload'] as const).map(mode => <button key={mode} type="button" className={`tsf-mode-btn${inputMode === mode ? ' active' : ''}`} aria-pressed={inputMode === mode} disabled={loading} onClick={() => {
            if (mode === inputMode) return
            setInputMode(mode)
            setSelectedTsfPath('')
            setStandaloneFile(null)
            clearAnalysis()
          }}>{mode === 'archive' ? 'From TSF archive' : 'Upload log'}</button>)}
        </div>
        {inputMode === 'archive' ? <div className="tsf-form-row">
          <label className="tsf-field"><span>Find archive file</span><input type="search" value={fileQuery} onChange={e => setFileQuery(e.target.value)} placeholder="Filter by path…" disabled={loading} /></label>
          <label className="tsf-field tsf-field-grow"><span>Diagnostic file</span>
            <select className="ui-compact-select" value={selectedTsfPath} disabled={loading} onChange={e => {
              const path = e.target.value
              setSelectedTsfPath(path)
              if (path) void handleAnalyze(null, path)
              else clearAnalysis()
            }}>
              <option value="">Choose a file from TSF</option>
              {archiveFiles.map(path => <option key={path} value={path}>{path}</option>)}
            </select>
          </label>
        </div> : <FileUpload file={standaloneFile} disabled={loading} accept=".txt,.log,.csv,.out,.zip,.tar,.tgz,.gz" title="Drop diagnostic file here" onChange={file => {
          setStandaloneFile(file)
          if (file) void handleAnalyze(file, '')
          else clearAnalysis()
        }} />}
        {inputMode === 'archive' && <div role="group" aria-label="Archive time window" className="tsf-form-row">
          <label className="tsf-field"><span>Start time (optional)</span>
            <input type="datetime-local" step="1" value={windowStart} disabled={loading} onChange={e => setWindowStart(e.target.value)} />
          </label>
          <label className="tsf-field"><span>End time (optional)</span>
            <input type="datetime-local" step="1" value={windowEnd} disabled={loading} onChange={e => setWindowEnd(e.target.value)} />
          </label>
          <div className="tsf-field-action">
            <Button size="compact" type="button" variant="secondary" disabled={loading || !selectedTsfPath}
              onClick={() => void handleAnalyze(null, selectedTsfPath)}>Apply time window</Button>
            <Button size="compact" type="button" variant="secondary" disabled={loading || !selectedTsfPath}
              onClick={() => {
                setWindowStart('')
                setWindowEnd('')
                void handleAnalyze(null, selectedTsfPath, { start: '', end: '' })
              }}>Clear window</Button>
          </div>
          <p className="tsf-muted-note">Times use the source clock. Both boundaries are included. Events without timestamps are excluded when a window is set.</p>
        </div>}
        {loading && <LoadingState label="Analyzing diagnostic log…" />}
        {error && !loading && (selectedTsfPath || standaloneFile) && <div><Button type="button" variant="secondary" size="compact" onClick={() => void handleAnalyze()}>Retry analysis</Button></div>}
        <p className="tsf-muted-note">
          Credential masking is best effort; review exports before sharing.
        </p>
      </section>

      {error && <ErrorBanner message={error} />}
      {dlStatus && <Toast message={dlStatus} onDismiss={() => setDlStatus('')} />}

      {analysis && (
        <>
          {analysis.coverage && <div role="status" className="tsf-muted-note">
            Scanned {analysis.coverage.lines_read.toLocaleString()} lines
            {' · '}{analysis.coverage.events_seen.toLocaleString()} events examined
            {' · '}{analysis.coverage.retained.toLocaleString()} retained
            {analysis.coverage.first_timestamp && <> · {analysis.coverage.first_timestamp} to {analysis.coverage.last_timestamp}</>}
            {' · '}{analysis.coverage.unknown_timestamps.toLocaleString()} unknown timestamps
            {analysis.coverage.unknown_excluded > 0 && <> ({analysis.coverage.unknown_excluded.toLocaleString()} excluded)</>}
            {analysis.coverage.outside_window > 0 && <> · {analysis.coverage.outside_window.toLocaleString()} outside window</>}
          </div>}
          {analysis.limited && (
            <AlertBox tone="warn" title="Partial Scan">
              {analysis.coverage
                ? `Coverage limited by ${analysis.coverage.reasons.map(reason => COVERAGE_REASONS[reason] ?? reason).join(', ')}. Results cover the scanned portion only.`
                : 'Input limit (32 MiB / 50,000 rows) or binary/oversized line encountered. Results are partial.'}
            </AlertBox>
          )}
          {inputMode === 'archive' && analysis.coverage?.continuation && <Button size="compact" type="button" disabled={loading}
            onClick={() => void handleAnalyze(null, selectedTsfPath, analyzedWindow, analysis.coverage?.continuation ?? undefined)}>
            Continue diagnostic scan
          </Button>}

          <section className="tsf-section">
            <MetricGrid
              columns={3}
              items={[
                { id: 'rows', label: 'Retained events', value: analysis.total_rows.toLocaleString() },
                { id: 'files', label: 'Source files', value: analysis.source_files.length.toLocaleString() },
                { id: 'categories', label: 'Categories', value: analysis.categories.length.toLocaleString() },
              ]}
            />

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

            <TabBar
              ariaLabel="Log Analyzer views"
              activeId={activeTab}
              onChange={(id) => setActiveTab(id as typeof activeTab)}
              tabs={[
                { id: 'overview', label: 'Overview' },
                { id: 'timeline', label: 'Event timeline' },
                { id: 'vpn', label: 'VPN sessions' },
                { id: 'findings', label: 'Diagnostic findings' },
                { id: 'connections', label: 'Connection visualization' },
                { id: 'raw', label: 'Original evidence' },
              ]}
            />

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
                      <Button size="compact" type="button" variant="secondary" disabled={timelinePage <= 1} onClick={() => setTimelinePage(timelinePage - 1)}>
                        ← Previous
                      </Button>
                      <span className="tsf-pager-info">
                        Page {pagedData.page} / {pagedData.total_pages} · {pagedData.total_filtered.toLocaleString()} rows
                      </span>
                      <Button size="compact" type="button" variant="secondary" disabled={timelinePage >= pagedData.total_pages} onClick={() => setTimelinePage(timelinePage + 1)}>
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
                        size="compact"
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
                        <span className="inventory-tone-neutral">{activeConv.State}</span>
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
                          <select className="ui-compact-select"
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
                          {String(r.File)}:{String(r.Line)}{Number(r.EndLine) > Number(r.Line) ? `–${String(r.EndLine)}` : ''} | {String(r.Event || '').slice(0, 120)}
                        </summary>
                        <pre className="tsf-context-pre">{String(r.Text || '')}</pre>
                        {inputMode === 'archive' && <Button size="compact" type="button" variant="secondary"
                          onClick={() => onOpenInExplorer(String(r.File), Number(r.Line))}>Open source line</Button>}
                      </details>
                    ))}
                  </div>
                  {pagedData && pagedData.total_pages > 1 && (
                    <div className="tsf-pager" style={{ marginTop: 8 }}>
                      <Button size="compact" type="button" variant="secondary" disabled={rawPage <= 1} onClick={() => setRawPage(rawPage - 1)}>
                        ← Previous
                      </Button>
                      <span className="tsf-pager-info">Page {pagedData.page} / {pagedData.total_pages}</span>
                      <Button size="compact" type="button" variant="secondary" disabled={rawPage >= pagedData.total_pages} onClick={() => setRawPage(rawPage + 1)}>
                        Next →
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>

          <section className="tsf-section" aria-label="Export diagnostic report">
            <h4 className="tsf-card-subtitle">Diagnostic Report Export</h4>
            <div className="tsf-form-row">
              <label className="tsf-field tsf-field-grow">
                <span>Site / case reference</span>
                <input type="text" value={reportCustomer} onChange={(e) => setReportCustomer(e.target.value)} />
              </label>
              <label className="tsf-field">
                <span>Report content</span>
                <select className="ui-compact-select" value={reportContent} onChange={e => setReportContent(e.target.value as typeof reportContent)}>
                  <option value="findings">Diagnostic findings</option>
                  <option value="events">Filtered structured events</option>
                  <option value="groups">Grouped observations</option>
                  <option value="timeline">Investigation timeline</option>
                </select>
              </label>
              <label className="tsf-field">
                <span>Format</span>
                <select className="ui-compact-select" value={reportFmt} onChange={(e) => setReportFmt(e.target.value as typeof reportFmt)}>
                  <option value="text">Text (.txt)</option>
                  <option value="excel">Excel (.xlsx)</option>
                  <option value="word">Word (.docx)</option>
                  <option value="pdf">PDF (.pdf)</option>
                </select>
              </label>
              <div className="tsf-field-action">
                <Button size="compact" type="button" variant="primary" disabled={exporting} onClick={() => void handleExportReport()}>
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
