import { useCallback, useEffect, useMemo, useState } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { MetricGrid } from '../../components/templates/MetricGrid'
import { LoadingState } from '../../components/common/LoadingState'
import { Toast } from '../../components/common/Toast'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { LifecycleCard } from '../report/LifecycleCard'
import { downloadCsvRows } from '../report/presentation/columns'
import { exportTsfHealthReport, fetchTsfHealth } from './tsfApi'
import { TsfSnapshotTables } from './TsfSnapshotTables'
import { TsfNetworkInvestigationPanel } from './TsfNetworkInvestigationPanel'
import type { TsfHealthResponse, TsfHealthRow, TsfNetworkRequest } from './types'

function statusBadgeVariant(status: string): 'deny' | 'warn' | 'allow' | 'muted' {
  const low = status.toLowerCase()
  if (low.startsWith('critical')) return 'deny'
  if (low.startsWith('warning')) return 'warn'
  if (low.startsWith('healthy') || low.startsWith('ok') || low.startsWith('good')) return 'allow'
  return 'muted'
}

export function TsfHealthPanel({
  sessionId,
  onOpenInExplorer,
  onSearchEvents,
  initialData,
}: {
  sessionId: string
  onOpenInExplorer: (relPath: string, lineNo: number) => void
  onSearchEvents: (query: string) => void
  initialData?: TsfHealthResponse | null
}) {
  const [revision, setRevision] = useState(0)
  const [network, setNetwork] = useState<{ revision: number; request: TsfNetworkRequest } | null>(null)
  const investigate = useCallback((request: TsfNetworkRequest) => {
    setNetwork(previous => ({ revision: (previous?.revision ?? 0) + 1, request }))
  }, [])
  const [result, setResult] = useState<{ session: string; revision: number; data: TsfHealthResponse | null; error: string | null } | null>(null)
  const current = result?.session === sessionId && result.revision === revision ? result : null
  const data = current?.data ?? (revision === 0 ? initialData ?? null : null)
  const loading = current === null && !data
  const [exportError, setExportError] = useState<string | null>(null)
  const error = current?.error ?? exportError
  const [customer, setCustomer] = useState('')
  const [format, setFormat] = useState<'excel' | 'word' | 'pdf'>('excel')
  const [exporting, setExporting] = useState(false)
  const [exportStatus, setExportStatus] = useState('')

  useEffect(() => {
    if (revision === 0 && initialData) return
    const controller = new AbortController()
    let active = true
    void fetchTsfHealth(sessionId, controller.signal)
      .then(data => { if (active) setResult({ session: sessionId, revision, data, error: null }) })
      .catch((err: unknown) => {
        if (active && !controller.signal.aborted) setResult({ session: sessionId, revision, data: null, error: err instanceof Error ? err.message : 'Failed to analyze TSF health.' })
      })
    return () => { active = false; controller.abort() }
  }, [sessionId, revision, initialData])

  const columns = useMemo<DataTableColumn<TsfHealthRow>[]>(() => [
    { key: 'Metric', label: 'Metric', widthPx: 210, cellText: (row) => row.Metric || '—' },
    {
      key: 'Value',
      label: 'Value',
      widthPx: 160,
      mono: true,
      cellText: (row) => row.Value || '—',
      isMuted: (row) => !row.Value || row.Value === 'Unknown',
    },
    {
      key: 'Status',
      label: 'Status',
      widthPx: 100,
      cellText: (row) => row.Status || '—',
      renderCell: (row) => (
        <span className={`inventory-tone-${statusBadgeVariant(row.Status) === 'allow' ? 'neutral' : statusBadgeVariant(row.Status)}`}>{row.Status}</span>
      ),
    },
    {
      key: 'Source',
      label: 'Source',
      widthPx: 240,
      mono: true,
      cellText: (row) => row.Source || '—',
      isMuted: (row) => !row.Source,
    },
    {
      key: 'Line',
      label: 'Line',
      widthPx: 64,
      mono: true,
      widthKind: 'short',
      cellText: (row) => ((row.Line ?? 0) > 0 ? String(row.Line) : '—'),
      isMuted: (row) => !((row.Line ?? 0) > 0),
    },
    {
      key: 'Evidence',
      label: 'Evidence',
      widthPx: 320,
      mono: true,
      cellText: (row) => row.Evidence || '—',
      isMuted: (row) => !row.Evidence,
    },
  ], [])

  const diskBars = useMemo(
    () => (data?.rows ?? [])
      .filter((r) => r.Metric.startsWith('Disk ') && r.Value.endsWith('%'))
      .map((r) => ({ label: r.Metric, pct: Number.parseFloat(r.Value) || 0, status: r.Status })),
    [data],
  )

  const dpCpuBars = useMemo(
    () => (data?.rows ?? [])
      .filter((r) => r.Metric.startsWith('DP CPU / ') && r.Value.endsWith('%'))
      .map((r) => ({ label: r.Metric, pct: Number.parseFloat(r.Value) || 0, status: r.Status })),
    [data],
  )

  async function handleExportReport() {
    setExporting(true)
    setExportStatus('')
    setExportError(null)
    try {
      const blob = await exportTsfHealthReport(sessionId, format, customer)
      const ext = format === 'excel' ? 'xlsx' : format === 'word' ? 'docx' : 'pdf'
      const saved = await saveBlobWithFallback(blob, `health_report.${ext}`)
      if (saved.status === 'saved') {
        setExportStatus(`Saved: ${saved.path || saved.filename}`)
      } else if (saved.status === 'downloaded') {
        setExportStatus(`Download started: ${saved.filename}`)
      }
    } catch (err: unknown) {
      setExportError(err instanceof Error ? err.message : 'Health report export failed.')
    } finally {
      setExporting(false)
    }
  }

  if (loading && !data) {
    return <LoadingState label="Reading selected diagnostic files…" />
  }

  const rows = data?.rows ?? []
  const findingsCount = rows.filter((r) => r.Status.startsWith('Warning') || r.Status.startsWith('Critical')).length
  const unknownCount = rows.filter((r) => r.Status === 'Unknown').length

  return (
    <div className="tsf-subpanel tsf-health-panel">
      <section className="tsf-section" aria-label="TSF Health Check">
        <div className="tsf-health-header">
          <div>
            <h3 className="tsf-health-title">TSF Health Check</h3>
            <p className="tsf-muted-note">
              Palo Alto diagnostic snapshot — not live monitoring. Missing evidence is marked Unknown.
            </p>
          </div>
          <Button type="button" variant="secondary" className="button-compact" disabled={loading} onClick={() => { setExportError(null); setRevision(n => n + 1) }}>
            {loading ? 'Refreshing…' : '↻ Re-run'}
          </Button>
        </div>

        {error && <ErrorBanner message={error} />}
        {exportStatus && <Toast message={exportStatus} onDismiss={() => setExportStatus('')} />}

        {data && (
          <>
            <MetricGrid
              className="tsf-health-metrics"
              columns={3}
              items={[
                { id: 'scanned', label: 'Files inspected', value: data.scanned.toLocaleString() },
                { id: 'findings', label: 'Review findings', value: findingsCount.toLocaleString(), tone: findingsCount ? 'warn' : 'default' },
                { id: 'unknown', label: 'Unknown metrics', value: unknownCount.toLocaleString() },
              ]}
            />
            <p className="tsf-muted-note" style={{ marginTop: 8 }}>
              {data.skipped} candidate files skipped. Thresholds are application heuristics, not vendor fault diagnoses. CPU readings are snapshots.
            </p>
          </>
        )}
      </section>

      {(diskBars.length > 0 || dpCpuBars.length > 0) && (
        <div className="tsf-chart-grid">
          {diskBars.length > 0 && (
            <section className="tsf-section">
              <h4 className="tsf-card-subtitle">Disk utilization</h4>
              <div className="tsf-bar-list">
                {diskBars.map((b) => (
                  <div key={b.label} className="tsf-bar-row">
                    <span className="tsf-bar-label fw-mono" title={b.label}>{b.label}</span>
                    <div className="tsf-bar-track">
                      <div
                        className={`tsf-bar-fill tsf-bar-${statusBadgeVariant(b.status)}`}
                        style={{ width: `${Math.min(100, Math.max(0, b.pct))}%` }}
                      />
                    </div>
                    <span className="tsf-bar-val fw-mono">{b.pct}%</span>
                  </div>
                ))}
              </div>
            </section>
          )}
          {dpCpuBars.length > 0 && (
            <section className="tsf-section">
              <h4 className="tsf-card-subtitle">Dataplane CPU by group</h4>
              <div className="tsf-bar-list">
                {dpCpuBars.map((b) => (
                  <div key={b.label} className="tsf-bar-row">
                    <span className="tsf-bar-label fw-mono" title={b.label}>{b.label}</span>
                    <div className="tsf-bar-track">
                      <div
                        className={`tsf-bar-fill tsf-bar-${statusBadgeVariant(b.status)}`}
                        style={{ width: `${Math.min(100, Math.max(0, b.pct))}%` }}
                      />
                    </div>
                    <span className="tsf-bar-val fw-mono">{b.pct}%</span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {data?.lifecycle && (
        <LifecycleCard lifecycle={data.lifecycle} />
      )}

      {data?.snapshots && (
        <TsfSnapshotTables groups={data.snapshots} onOpenInExplorer={onOpenInExplorer} onInvestigate={investigate} />
      )}

      <div className="action-row">
        <Button type="button" variant="secondary" onClick={() => investigate({ kind: 'route' })}>Route lookup</Button>
        <Button type="button" variant="secondary" onClick={() => investigate({ kind: 'vpn' })}>Investigate VPN</Button>
        <Button type="button" variant="secondary" onClick={() => investigate({ kind: 'ha' })}>Investigate HA</Button>
      </div>
      {network && <TsfNetworkInvestigationPanel key={network.revision} sessionId={sessionId} initial={network.request}
        onOpenSource={onOpenInExplorer} onSearchEvents={onSearchEvents} />}

      {data && (
        <section className="tsf-section" aria-label="Health findings table">
          <div className="tsf-health-header">
            <div><h4 className="tsf-card-subtitle">Observed Metrics</h4><p className="tsf-muted-note">Select a row with source evidence to open it in File Explorer.</p></div>
            <Button
              type="button"
              variant="secondary"
              className="button-compact"
              onClick={() => downloadCsvRows(['Metric', 'Value', 'Status', 'Source', 'Line', 'Command', 'Evidence'], rows, 'tsf_health.csv')}
            >
              ⬇ Download CSV
            </Button>
          </div>
          <DataTable
            columns={columns}
            rows={rows}
            ariaLabel="TSF observed health metrics"
            wrapClassName="tsf-health-table"
            resizable
            totalCount={rows.length}
            rowKey={(row, idx) => `${row.Metric}:${row.Source}:${idx}`}
            onRowClick={(row) => {
              if (row.Source) onOpenInExplorer(row.Source, Number(row.Line || 0))
            }}
          />
        </section>
      )}

      {data && (
        <section className="tsf-section" aria-label="Export Health Report">
          <h4 className="tsf-card-subtitle">Export Health Report</h4>
          <div className="tsf-form-row">
            <label className="tsf-field tsf-field-grow">
              <span>Customer / site (optional)</span>
              <input
                type="text"
                placeholder="Acme Corp — HQ"
                value={customer}
                onChange={(e) => setCustomer(e.target.value)}
              />
            </label>
            <label className="tsf-field">
              <span>Format</span>
              <select value={format} onChange={(e) => setFormat(e.target.value as 'excel' | 'word' | 'pdf')}>
                <option value="excel">Excel (.xlsx)</option>
                <option value="word">Word (.docx)</option>
                <option value="pdf">PDF (.pdf)</option>
              </select>
            </label>
            <div className="tsf-field-action">
              <Button type="button" variant="primary" disabled={exporting} onClick={() => void handleExportReport()}>
                {exporting ? 'Generating…' : 'Generate & Download'}
              </Button>
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
