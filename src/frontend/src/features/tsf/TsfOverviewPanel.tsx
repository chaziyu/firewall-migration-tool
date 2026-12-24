import { useEffect, useState } from 'react'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { checkTsfLogCoverage, fetchTsfHealth, fetchTsfOverview } from './tsfApi'
import { useTsfScan } from './hooks/useTsfScan'
import { TsfScanControls } from './TsfScanControls'
import type { TsfHealthResponse, TsfSourceLogCoverage, TsfOverviewResponse, TsfSourceCategory } from './types'

function mergeCoverage(previous: TsfSourceLogCoverage, page: TsfSourceLogCoverage): TsfSourceLogCoverage {
  const old = new Map(previous.coverage.map(item => [item.file, item]))
  return { ...page, coverage: page.coverage.map(item => {
    const prior = old.get(item.file)
    const first = [prior?.first, item.first].filter((stamp): stamp is string => !!stamp).sort()[0]
    const last = [prior?.last, item.last].filter((stamp): stamp is string => !!stamp).sort().at(-1)
    return { ...item, first, last, unknown: (prior?.unknown ?? 0) + (item.unknown ?? 0) }
  }) }
}

export function TsfOverviewPanel({ sessionId, health, onHealth, onScenario, onOpenSource, onHealthCheck }: {
  sessionId: string
  health: TsfHealthResponse | null
  onHealth: (data: TsfHealthResponse) => void
  onScenario: (shortcut: TsfSourceCategory['shortcut']) => void
  onOpenSource: (path: string, line: number) => void
  onHealthCheck: () => void
}) {
  const [catalog, setCatalog] = useState<TsfOverviewResponse | null>(null)
  const [error, setError] = useState('')
  const [healthError, setHealthError] = useState('')
  const coverage = useTsfScan<TsfSourceLogCoverage>()
  async function refreshCatalog() {
    try { setCatalog(await fetchTsfOverview(sessionId, undefined, true)); setError('') }
    catch { setError('Unable to load the source catalog.') }
  }
  useEffect(() => {
    const controller = new AbortController()
    void fetchTsfOverview(sessionId, controller.signal, true).then(data => {
      if (!controller.signal.aborted) setCatalog(data)
    }).catch(() => { if (!controller.signal.aborted) setError('Unable to load the source catalog.') })
    void fetchTsfHealth(sessionId, controller.signal).then(data => {
      if (!controller.signal.aborted) onHealth(data)
    }).catch(() => { if (!controller.signal.aborted) setHealthError('Health evidence could not be loaded.') })
    return () => controller.abort()
  }, [sessionId, onHealth])
  const device = health?.rows.filter(row => ['Hostname', 'Model', 'PAN-OS version', 'Uptime'].includes(row.Metric)) ?? []
  const findings = health?.rows.filter(row => /^(Warning|Critical)/.test(row.Status)) ?? []
  const inspected = new Set(health?.rows.map(row => row.Source).filter(Boolean) ?? [])
  return <div className="tsf-subpanel tsf-tool-panel">
    <section className="tsf-section" aria-label="Device overview">
      <h3>Device overview</h3>
      <p className="tsf-muted-note">Offline archive observations. Log time coverage remains unscanned until a search runs.</p>
      {healthError && <ErrorBanner message={healthError} />}
      {!health && !healthError && <p role="status">Reading health evidence...</p>}
      {device.map(row => <p key={row.Metric}><strong>{row.Metric}</strong> · {row.Value}</p>)}
      {health && <p>{findings.length} health findings · {health.rows.filter(row => row.Status === 'Unknown').length} unknown metrics</p>}
      {findings.slice(0, 8).map((row, i) => <p key={row.Metric + i}>{row.Status} · {row.Metric} · {row.Value}</p>)}
      <Button type="button" onClick={onHealthCheck}>Open Health Check</Button>
    </section>
    <section className="tsf-section" aria-label="Diagnostic source catalog">
      <h3>Diagnostic sources</h3>
      <Button type="button" onClick={() => void refreshCatalog()}>Refresh sources</Button>
      <Button type="button" disabled={coverage.loading} onClick={() => coverage.scan(
        (cursor, signal) => checkTsfLogCoverage(sessionId, cursor, signal), () => false, mergeCoverage,
      )}>Check log coverage</Button>
      <TsfScanControls progress={coverage.result?.progress} bytes={coverage.bytes} loading={coverage.loading}
        cancelled={coverage.cancelled} continuation={coverage.result?.continuation}
        onCancel={coverage.cancel} onContinue={coverage.continueScan} />
      {coverage.error && <ErrorBanner message={coverage.error} />}
      {coverage.result?.coverage.map(item => <p key={item.file}>{item.file} · {item.status}
        {item.first && item.last && <> · {item.first} to {item.last}</>}
        {!!item.unknown && <> · {item.unknown} uncertain timestamps</>}</p>)}
      {error && <ErrorBanner message={error} />}
      {!catalog && !error && <p role="status">Loading source catalog...</p>}
      {catalog?.catalog.map(group => <section key={group.category} className="tsf-section">
        <h4>{group.category} · {group.total} sources</h4>
        <Button type="button" disabled={!group.shortcut?.enabled} onClick={() => onScenario(group.shortcut)}>Investigate {group.category}</Button>
        {group.files.map(file => <p key={file.path}>
          <button type="button" className="text-button" onClick={() => onOpenSource(file.path, 0)}>{file.path}</button>
          {' · '}{inspected.has(file.path) ? 'Health evidence inspected' : file.status}
          {file.observed_range && <> · Observed {file.observed_range.first} to {file.observed_range.last} (partial coverage)</>}
        </p>)}
        {(group.embedded ?? []).map(capture => <p key={capture.path + ':' + capture.line}>
          <button type="button" className="text-button" onClick={() => onOpenSource(capture.path, capture.line)}>
            {capture.command}</button> · {capture.status} · line {capture.line}
        </p>)}
        {group.capture_scan === 'Partial' && <p className="tsf-muted-note">Embedded command scan is partial.</p>}
        {group.omitted > 0 && <p>{group.omitted} additional sources</p>}
        {group.missing.length > 0 && <p className="tsf-muted-note">No standalone file · {group.missing.join(', ')}</p>}
      </section>)}
    </section>
  </div>
}
