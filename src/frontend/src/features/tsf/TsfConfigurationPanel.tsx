import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { rememberReturnedDigest } from '../source/sourceApi'
import type { SourcePreviewData } from '../source/types'
import { deleteTsfSession, fetchTsfProgress, uploadTsfArchive } from './tsfApi'
import {
  compareTsfConfigurations, fetchConfigurationCatalog, openTsfConfiguration,
  type ConfigurationCatalog, type ConfigurationComparison, type ConfigurationDiffRow,
} from './tsfConfigurationApi'

const columns: DataTableColumn<ConfigurationDiffRow>[] = [
  { key: 'change', label: 'Change', widthPx: 100 },
  { key: 'item', label: 'Item', widthPx: 220 },
  { key: 'scope', label: 'Scope', widthPx: 160 },
  { key: 'details', label: 'Selected fields', widthPx: 340 },
]

async function releaseSession(id: string) {
  await deleteTsfSession(id).catch(() => {})
}

// Finish indexing after an interrupted selection so the temporary session can be released.
async function uploadComparison(file: File): Promise<string> {
  const upload = await uploadTsfArchive(file)
  const deadline = Date.now() + 15 * 60 * 1000
  while (Date.now() < deadline) {
    const progress = await fetchTsfProgress(upload.job_id)
    if (progress.status === 'done') return progress.session_id
    if (progress.status === 'error') throw new Error(progress.error || 'Comparison archive could not be opened.')
    await new Promise(resolve => setTimeout(resolve, 750))
  }
  throw new Error('Comparison archive indexing timed out.')
}

export function TsfConfigurationPanel({ sessionId, onOpenConfiguration }: {
  sessionId: string
  onOpenConfiguration?: (preview: SourcePreviewData, opener: HTMLElement) => void
}) {
  const [catalog, setCatalog] = useState<ConfigurationCatalog | null>(null)
  const [path, setPath] = useState('')
  const [otherCatalog, setOtherCatalog] = useState<ConfigurationCatalog | null>(null)
  const [otherPath, setOtherPath] = useState('')
  const [otherId, setOtherId] = useState('')
  const [comparison, setComparison] = useState<ConfigurationComparison | null>(null)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const generation = useRef(0)
  const otherSession = useRef('')
  const request = useRef<AbortController | null>(null)
  const invalidateUploads = useCallback(() => { generation.current++ }, [])

  useEffect(() => {
    const controller = new AbortController()
    void fetchConfigurationCatalog(sessionId, controller.signal).then(setCatalog).catch(cause => {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Unable to load configurations.')
    })
    return () => {
      controller.abort()
      invalidateUploads()
      request.current?.abort()
      const id = otherSession.current
      otherSession.current = ''
      if (id) void releaseSession(id)
    }
  }, [sessionId, invalidateUploads])

  function invalidateComparison() {
    request.current?.abort()
    setComparison(null)
    setError('')
  }

  function closeComparison() {
    invalidateUploads()
    invalidateComparison()
    const id = otherSession.current
    otherSession.current = ''
    if (id) void releaseSession(id)
    setOtherId('')
    setOtherPath('')
    setOtherCatalog(null)
    setBusy('')
  }

  async function selectArchive(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    closeComparison()
    const current = ++generation.current
    setBusy('Opening comparison archive…')
    let id = ''
    try {
      id = await uploadComparison(file)
      if (current !== generation.current) { await releaseSession(id); return }
      otherSession.current = id
      const next = await fetchConfigurationCatalog(id)
      if (current !== generation.current) return
      setOtherId(id)
      setOtherCatalog(next)
    } catch (cause) {
      if (id && otherSession.current === id) { otherSession.current = ''; void releaseSession(id) }
      if (current === generation.current) setError(cause instanceof Error ? cause.message : 'Unable to open comparison archive.')
    } finally {
      if (current === generation.current) setBusy('')
    }
  }

  async function open(opener: HTMLElement) {
    if (!path || !onOpenConfiguration) return
    const controller = new AbortController()
    request.current = controller
    setBusy('Analyzing configuration…')
    setError('')
    try {
      const preview = await openTsfConfiguration(sessionId, path, controller.signal)
      if (controller.signal.aborted) return
      rememberReturnedDigest(preview.source_evidence, preview)
      onOpenConfiguration(preview, opener)
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Unable to analyze configuration.')
    } finally {
      if (!controller.signal.aborted) setBusy('')
    }
  }

  async function compare() {
    if (!path || !otherId || !otherPath) return
    const controller = new AbortController()
    request.current = controller
    setBusy('Comparing configurations…')
    setError('')
    try {
      const result = await compareTsfConfigurations(sessionId, path, otherId, otherPath, controller.signal)
      if (!controller.signal.aborted) setComparison(result)
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Unable to compare configurations.')
    } finally {
      if (!controller.signal.aborted) setBusy('')
    }
  }

  function selector(label: string, data: ConfigurationCatalog | null, selected: string, change: (value: string) => void) {
    return <label className="tsf-field tsf-field-grow"><span>{label}</span>
      <select className="ui-compact-select" value={selected} onChange={event => { invalidateComparison(); change(event.target.value) }} disabled={Boolean(busy)}>
        <option value="">Select a running configuration</option>
        {data?.candidates.map(candidate => <option key={candidate.path} value={candidate.path} disabled={!candidate.eligible}>
          {candidate.path}{candidate.reason ? ` — ${candidate.reason}` : ''}
        </option>)}
      </select>
    </label>
  }

  return <section className="tsf-section tsf-tool-panel" aria-label="Running configuration">
    <h4 className="tsf-card-subtitle">Embedded running configuration</h4>
    <p className="tsf-muted-note">Select an archived running configuration explicitly. Merge snapshots are excluded.</p>
    {error && <ErrorBanner message={error} />}
    {!catalog && !error && <p role="status">Loading configuration candidates…</p>}
    {catalog && !catalog.candidates.length && <p>No running configuration candidates were found.</p>}
    <div className="tsf-form-row">
      {selector('Baseline configuration', catalog, path, setPath)}
      <div className="tsf-field-action"><Button size="compact" type="button" variant="primary" disabled={!path || Boolean(busy) || !onOpenConfiguration} onClick={event => void open(event.currentTarget)}>
        Open in Read Config
      </Button></div>
    </div>
    {Boolean(catalog?.excluded.length) && <p className="tsf-muted-note">{catalog?.excluded.length} merge snapshot(s) excluded.</p>}
    {catalog?.limited && <p className="tsf-muted-note">The configuration catalog reached its display limit. Device identity remains unverified.</p>}
    <h4 className="tsf-card-subtitle">Compare two TSFs</h4>
    <label className="tsf-field"><span>Authorized comparison archive</span>
      <input type="file" accept=".zip,.tgz,.tar.gz" onChange={event => void selectArchive(event)} disabled={Boolean(busy)} />
    </label>
    {otherId && <>
      <div className="tsf-form-row">
        {selector('Comparison configuration', otherCatalog, otherPath, setOtherPath)}
        <div className="tsf-field-action"><Button size="compact" type="button" variant="primary" disabled={!path || !otherPath || Boolean(busy)} onClick={() => void compare()}>Compare configurations</Button></div>
        <div className="tsf-field-action"><Button size="compact" type="button" variant="secondary" onClick={closeComparison}>Close comparison archive</Button></div>
      </div>
      {Boolean(otherCatalog?.excluded.length) && <p className="tsf-muted-note">{otherCatalog?.excluded.length} comparison merge snapshot(s) excluded.</p>}
      {otherCatalog?.limited && <p className="tsf-muted-note">The comparison catalog reached its display limit. Device identity remains unverified.</p>}
    </>}
    {busy && <p role="status">{busy}</p>}
    {comparison && <>
      <p role="status">{comparison.identity === 'same' ? 'Same device verified by archived serial evidence.' :
        comparison.identity === 'different' ? 'Different devices verified by archived serial evidence.' :
          'Device identity is unverified. Treat this as a comparison of selected configurations.'}</p>
      {Object.entries(comparison.identity_evidence).map(([side, references]) => references.length > 0 &&
        <p className="tsf-muted-note" key={side}>{side} identity evidence · {references.map(ref => `${ref.source}:${ref.line}`).join(', ')}</p>)}
      <p>{Object.entries(comparison.result.summary).map(([key, value]) => `${key}: ${value}`).join(' · ')}</p>
      <p className="tsf-muted-note">{comparison.result.warning} {comparison.limited && 'Results are limited to 5,000 rows.'}</p>
      {comparison.result.domains.map(domain => <div key={domain.name}>
        <h5>{domain.name} ({domain.count})</h5>
        <DataTable columns={columns} rows={domain.rows} rowKey={row => row.id} ariaLabel={domain.name} resizable />
      </div>)}
    </>}
  </section>
}
