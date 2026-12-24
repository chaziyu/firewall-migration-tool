import { useState, type FormEvent } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { evidenceKey, MAX_EVIDENCE_ITEMS, type TsfInvestigation } from './hooks/useTsfInvestigation'
import { fetchTsfScenario } from './tsfApi'
import { useTsfScan } from './hooks/useTsfScan'
import { TsfScanControls, TsfScanSource } from './TsfScanControls'
import type { TsfScenarioKind, TsfScenarioResponse, TsfScenarioRow } from './types'

export function TsfScenarioPanel({ sessionId, kind, initialStart = '', initialEnd = '', investigation, onOpenSource, onAround, onChanges }: {
  sessionId: string
  kind: TsfScenarioKind
  initialStart?: string
  initialEnd?: string
  investigation: TsfInvestigation
  onOpenSource: (path: string, line: number) => void
  onAround: (stamp: string, minutes: number) => void
  onChanges: (stamp: string) => void
}) {
  const fields = kind === 'globalprotect' ? ['status', 'event', 'gateway', 'user'] : ['admin', 'command', 'operation_status', 'result', 'client']
  const filterFields = fields.filter(field => field !== 'operation_status')
  const label = (field: string) => field.replaceAll('_', ' ').replace(/^./, character => character.toUpperCase())
  const [filters, setFilters] = useState<Record<string, string>>({})
  const [start, setStart] = useState(initialStart.replace(' ', 'T'))
  const [end, setEnd] = useState(initialEnd.replace(' ', 'T'))
  const scanState = useTsfScan<TsfScenarioResponse>()
  const { result, loading, error } = scanState
  const [source, setSource] = useState('')
  const [detail, setDetail] = useState<TsfScenarioRow | null>(null)
  function scan(event: FormEvent) {
    event.preventDefault()
    setDetail(null)
    scanState.scan((continuation, signal) => fetchTsfScenario(sessionId, kind, filters, start, end, signal,
      { continuation, source: source || undefined }), page => page.observations.length + page.uncertain.length > 0)
  }
  const columns: DataTableColumn<TsfScenarioRow>[] = [
    { key: 'Timestamp', label: 'Source time', widthPx: 155 },
    ...fields.map(field => ({ key: field, label: label(field), widthPx: 130,
      cellText: (row: TsfScenarioRow) => row.fields[field] || 'Unknown' })),
    { key: 'File', label: 'File', widthPx: 180 },
    { key: 'Details', label: 'Details', widthPx: 80, renderCell: row =>
      <button type="button" className="text-button" onClick={() => setDetail(row)}>Details</button> },
  ]
  const selected = detail && investigation.evidence.some(row => evidenceKey(row) === evidenceKey(detail))
  return <div className="tsf-subpanel tsf-tool-panel">
    <section className="tsf-section">
      <h3>{kind === 'globalprotect' ? 'GlobalProtect investigation' : 'Configuration changes'}</h3>
      <p className="tsf-muted-note">Scan archived CLI observations. Source times and relationships remain provisional.</p>
      {kind === 'config' && <p className="tsf-muted-note">Configuration paths are shown only when the source table reports them. Operation arguments are omitted.</p>}
      <form onSubmit={event => void scan(event)}>
        <div className="tsf-form-row">
          {filterFields.map(field => <label key={field} className="tsf-field"><span>{label(field)}</span>
            <input value={filters[field] ?? ''} maxLength={120} onChange={e => setFilters(previous => ({ ...previous, [field]: e.target.value }))} /></label>)}
          <label className="tsf-field"><span>Start source time</span><input type="datetime-local" step="1" value={start} onChange={e => setStart(e.target.value)} /></label>
          <label className="tsf-field"><span>End source time</span><input type="datetime-local" step="1" value={end} onChange={e => setEnd(e.target.value)} /></label>
        </div>
        <TsfScanSource value={source} onChange={setSource} disabled={loading}
          paths={result?.coverage.map(item => item.file) ?? []} />
        <Button type="submit" disabled={loading}>Scan {kind === 'globalprotect' ? 'GlobalProtect' : 'changes'}</Button>
      </form>
      <TsfScanControls progress={result?.progress} bytes={scanState.bytes} loading={loading} cancelled={scanState.cancelled}
        continuation={result?.continuation} onCancel={scanState.cancel} onContinue={scanState.continueScan} />
      {error && <ErrorBanner message={error} />}
    </section>
    {result && <section className="tsf-section">
      <p>{result.note}</p><p>{result.observations.length} matching observations</p>
      <details><summary>Source coverage</summary>{result.coverage.map(item => <p key={item.file}>{item.file} · {item.status} · {item.count} scanned rows</p>)}
        {result.omitted_sources > 0 && <p>{result.omitted_sources} additional sources</p>}</details>
      {kind === 'globalprotect' && <>
        <details><summary>Failure distribution</summary><h4>By event</h4>
          {result.failures.map(item => <p key={item.event}>{item.event} · {item.count}</p>)}
          <h4>By gateway</h4>{result.failure_gateways.map(item => <p key={item.gateway}>{item.gateway} · {item.count}</p>)}</details>
        <details><summary>Repeated explicit session IDs ({result.groups.length})</summary>{result.groups.map((group, i) => <p key={i}>
          {group.identity.join(' · ')} {group.references.map(ref => <button type="button" className="text-button" key={ref.File + ref.Line}
            onClick={() => onOpenSource(ref.File, ref.Line)}>{ref.File}:{ref.Line}</button>)}</p>)}</details>
        <details><summary>Related observations ({result.related?.length ?? 0})</summary>
          <p>Nearby records with matching identifiers may be related. These links do not establish a session or cause.</p>
          {result.related?.map((group, i) => <p key={i}>{group.basis.join(' + ')} · {group.references.map(ref =>
            <button type="button" className="text-button" key={ref.File + ref.Line}
              onClick={() => onOpenSource(ref.File, ref.Line)}>{ref.File}:{ref.Line}</button>)}</p>)}
        </details>
      </>}
      <DataTable rows={result.observations} columns={columns} rowKey={row => evidenceKey(row)} />
      {result.uncertain.length > 0 && <details><summary>Unknown source times ({result.uncertain.length})</summary>
        <DataTable rows={result.uncertain} columns={columns} rowKey={row => evidenceKey(row)} /></details>}
      {detail && <section className="tsf-event-details" aria-label="Observation details">
        <h4>{detail.Timestamp || 'Unknown time'} · {detail.File}:{detail.Line}-{detail.EndLine ?? detail.Line}</h4>
        <dl>{Object.entries(detail.fields).filter(([, value]) => value).map(([key, value]) =>
          <div key={key}><dt>{label(key)}</dt><dd>{value}</dd></div>)}</dl>
        <pre tabIndex={0}>{detail.Text}</pre>
        <Button type="button" onClick={() => onOpenSource(detail.File, detail.Line)}>Open source line</Button>
        <Button type="button" disabled={!selected && investigation.evidence.length >= MAX_EVIDENCE_ITEMS}
          onClick={() => investigation.toggleEvidence(detail)}>{selected ? 'Remove from evidence' : 'Add to evidence'}</Button>
        {detail.Timestamp && <Button type="button" onClick={() => onAround(detail.Timestamp, 15)}>Investigate +/-15 min</Button>}
        {kind === 'globalprotect' && detail.Timestamp && <Button type="button" onClick={() => onChanges(detail.Timestamp)}>Review preceding changes</Button>}
        <Button type="button" onClick={() => setDetail(null)}>Close details</Button>
      </section>}
    </section>}
  </div>
}
