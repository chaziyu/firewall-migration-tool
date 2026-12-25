import { useState, type FormEvent } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { fetchTsfTimeline } from './tsfApi'
import { useTsfScan } from './hooks/useTsfScan'
import { TsfScanControls, TsfScanSource } from './TsfScanControls'
import { evidenceKey, MAX_EVIDENCE_ITEMS, type TsfInvestigation } from './hooks/useTsfInvestigation'
import type { TsfTimelineEvent, TsfTimelineResponse } from './types'

const TIMELINE_CATEGORIES = ['GlobalProtect', 'IPsec VPN', 'Network & Routing', 'HA & Failover',
  'System Resources', 'Configuration Changes']

export function TsfTimelinePanel({ sessionId, initialWindow, investigation, onOpenSource, onAround }: {
  sessionId: string
  initialWindow?: { start: string; end: string }
  investigation: TsfInvestigation
  onOpenSource: (path: string, line: number) => void
  onAround: (stamp: string, minutes: number) => void
}) {
  const [start, setStart] = useState(initialWindow?.start ?? '')
  const [end, setEnd] = useState(initialWindow?.end ?? '')
  const [categories, setCategories] = useState(TIMELINE_CATEGORIES)
  const scanState = useTsfScan<TsfTimelineResponse>()
  const { result, loading, error } = scanState
  const [source, setSource] = useState('')
  const [detail, setDetail] = useState<TsfTimelineEvent | null>(null)
  function scan(event: FormEvent) {
    event.preventDefault()
    setDetail(null)
    scanState.scan((continuation, signal) => fetchTsfTimeline(sessionId, {
      start, end, categories, continuation, source: source || undefined,
    }, signal), page => page.events.length > 0 || (!start && !end && page.uncertain.length > 0))
  }
  const columns: DataTableColumn<TsfTimelineEvent>[] = [
    { key: 'Timestamp', label: 'Source time', widthPx: 155 },
    { key: 'Category', label: 'Source category', widthPx: 150 },
    { key: 'File', label: 'File', widthPx: 210 },
    { key: 'Line', label: 'Line', widthPx: 65 },
    { key: 'Text', label: 'Observation' },
    { key: 'Details', label: 'Details', widthPx: 80, renderCell: row =>
      <button type="button" className="text-button" onClick={() => setDetail(row)}>Details</button> },
  ]
  const selected = detail && investigation.evidence.some(row => evidenceKey(row) === evidenceKey(detail))
  return <div className="tsf-subpanel tsf-tool-panel">
    <section className="tsf-section">
      <h3>Incident timeline</h3>
      <form onSubmit={event => void scan(event)}>
        <div className="tsf-form-row">
          <label className="tsf-field"><span>Start source time</span><input type="datetime-local" step="1" value={start} onChange={e => setStart(e.target.value)} /></label>
          <label className="tsf-field"><span>End source time</span><input type="datetime-local" step="1" value={end} onChange={e => setEnd(e.target.value)} /></label>
        </div>
        <div className="tsf-pill-group" role="group" aria-label="Source categories">
          {TIMELINE_CATEGORIES.map(category => <button type="button" key={category} className="tsf-pill-btn"
            aria-pressed={categories.includes(category)} onClick={() => {
              setSource('')
              setCategories(previous => previous.includes(category) ? previous.filter(c => c !== category) : [...previous, category])
            }}>{category}</button>)}
        </div>
        <TsfScanSource value={source} onChange={setSource} disabled={loading}
          paths={result?.coverage.map(item => item.file) ?? []} />
        <Button size="compact" type="submit" disabled={loading || !categories.length}>Scan timeline</Button>
      </form>
      <TsfScanControls progress={result?.progress} bytes={scanState.bytes} loading={loading} cancelled={scanState.cancelled}
        continuation={result?.continuation} onCancel={scanState.cancel} onContinue={scanState.continueScan} />
      {error && <ErrorBanner message={error} />}
    </section>
    {result && <section className="tsf-section">
      <p>{result.clock_note}</p>
      <p>{result.event_count} timed observations · {result.uncertain_count} with uncertain clocks</p>
      {(result.display_limited || result.catalog_omitted > 0) && <p role="status">This batch is bounded. Continue the scan or narrow the sources.</p>}
      <details><summary>Source coverage</summary>{result.coverage.map(item => <p key={item.file}>
        {item.file} · {item.status} · {item.count} matches</p>)}</details>
      <details><summary>Recurring observations ({result.groups.length})</summary>{result.groups.map((group, i) =>
        <div key={i}><p>{group.category} · {group.count} · {group.first} - {group.last} · {group.message}</p>
          {group.references.map(ref => <button type="button" className="text-button" key={ref.File + ':' + ref.Line}
            onClick={() => onOpenSource(ref.File, ref.Line)}>{ref.File}:{ref.Line}</button>)}
        </div>)}</details>
      {detail && <section className="tsf-event-details" aria-label="Timeline event details">
        <h4>{detail.Timestamp || 'Unknown time'} · {detail.Category}</h4>
        <p>{detail.File}:{detail.Line}-{detail.EndLine ?? detail.Line} · {detail.Clock} {detail['Clock offset']}</p>
        <pre tabIndex={0}>{detail.Text}</pre>
        <Button size="compact" type="button" variant="secondary" onClick={() => onOpenSource(detail.File, detail.Line)}>Open source line</Button>
        <Button size="compact" type="button" variant="secondary" disabled={!selected && investigation.evidence.length >= MAX_EVIDENCE_ITEMS}
          onClick={() => investigation.toggleEvidence(detail)}>{selected ? 'Remove from evidence' : 'Add to evidence'}</Button>
        {detail.Timestamp && <div className="tsf-pill-group">{[5, 15, 30].map(minutes =>
          <Button size="compact" type="button" variant="secondary" key={minutes} onClick={() => onAround(detail.Timestamp, minutes)}>Investigate +/-{minutes} min</Button>)}</div>}
        <Button size="compact" type="button" variant="secondary" onClick={() => setDetail(null)}>Close details</Button>
      </section>}
      <h4>Source-local observations</h4>
      <DataTable rows={result.events} columns={columns} rowKey={row => row.File + ':' + row.Line} />
      <details><summary>Unplaced or uncertain clocks ({result.uncertain_count})</summary>
        <DataTable rows={result.uncertain} columns={columns} rowKey={row => row.File + ':' + row.Line} />
      </details>
    </section>}
  </div>
}
