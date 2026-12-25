import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { investigateTsfNetwork } from './tsfApi'
import type { TsfNetworkRequest, TsfNetworkResponse, TsfNetworkRow } from './types'

export function TsfNetworkInvestigationPanel({ sessionId, initial, onOpenSource, onSearchEvents }: {
  sessionId: string
  initial: TsfNetworkRequest
  onOpenSource: (path: string, line: number) => void
  onSearchEvents: (query: string) => void
}) {
  const [kind, setKind] = useState(initial.kind)
  const [address, setAddress] = useState(initial.address ?? '')
  const [router, setRouter] = useState(initial.router ?? '')
  const [identifier, setIdentifier] = useState(Object.entries(initial.identifiers ?? {})[0]?.[0] ?? 'Gateway')
  const [value, setValue] = useState(Object.entries(initial.identifiers ?? {})[0]?.[1] ?? '')
  const [request, setRequest] = useState<TsfNetworkRequest>(initial)
  const [result, setResult] = useState<TsfNetworkResponse | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const controller = new AbortController()
    void investigateTsfNetwork(sessionId, request, controller.signal).then(data => {
      if (!controller.signal.aborted) setResult(data)
    }).catch((cause: unknown) => {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Investigation failed.')
    }).finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [sessionId, request])

  function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setResult(null)
    setLoading(true)
    setRequest(kind === 'route' ? { kind, address, router, source: initial.source }
      : kind === 'vpn' ? { kind, identifiers: { [identifier]: value }, source: initial.source } : { kind, source: initial.source })
  }

  const columns = useMemo<DataTableColumn<TsfNetworkRow>[]>(() => {
    const fields = [...new Set((result?.rows ?? []).flatMap(row => Object.keys(row.Fields ?? {})))]
    return [
      { key: 'Capture', label: 'Capture', widthPx: 74, widthKind: 'short' },
      ...fields.map((field): DataTableColumn<TsfNetworkRow> => ({
        key: field, label: field, widthPx: 150, mono: true, cellText: row => row.Fields?.[field] || '—',
      })),
      ...(result?.kind === 'ha' ? [
        { key: 'Scope', label: 'Scope', widthPx: 140 },
        { key: 'Field', label: 'Field', widthPx: 180 },
        { key: 'Value', label: 'Value', widthPx: 140 },
        { key: 'Description', label: 'Description', widthPx: 220 },
      ] : []),
      ...(result?.kind === 'route' ? [{ key: 'Prefix length', label: 'Prefix length', widthPx: 100 }] : []),
      ...(result?.kind === 'vpn' ? [{ key: 'Matched identifiers', label: 'Matched identifiers', widthPx: 180,
        cellText: (row: TsfNetworkRow) => row['Matched identifiers']?.join(', ') ?? '—' },
        { key: 'Peer discrepancy', label: 'Peer discrepancy', widthPx: 140,
          cellText: (row: TsfNetworkRow) => row['Peer discrepancy'] ? 'Review' : '—' }] : []),
      { key: 'Command', label: 'Command', widthPx: 220, mono: true },
      { key: 'Source', label: 'Source', widthPx: 220, mono: true },
      { key: 'Line', label: 'Line', widthPx: 64, widthKind: 'short' },
    ]
  }, [result])

  return (
    <section className="tsf-section tsf-tool-panel" aria-label="Network investigation">
      <h4 className="tsf-card-subtitle">Network investigation</h4>
      <form onSubmit={submit}>
        <div className="tsf-form-row">
          <label className="tsf-field"><span>Investigation</span>
            <select className="ui-compact-select" value={kind} onChange={event => setKind(event.target.value as TsfNetworkRequest['kind'])}>
              <option value="route">Route lookup</option><option value="vpn">VPN associations</option><option value="ha">HA history</option>
            </select>
          </label>
          {kind === 'route' && <>
            <label className="tsf-field tsf-field-grow"><span>Destination address</span>
              <input required value={address} maxLength={64} onChange={event => setAddress(event.target.value)} spellCheck={false} />
            </label>
            <label className="tsf-field"><span>Virtual router (optional)</span>
              <input value={router} maxLength={128} onChange={event => setRouter(event.target.value)} />
            </label>
          </>}
          {kind === 'vpn' && <>
            <label className="tsf-field"><span>Identifier type</span>
              <select className="ui-compact-select" value={identifier} onChange={event => setIdentifier(event.target.value)}>
                {['Gateway', 'Tunnel', 'Tunnel ID', 'Peer'].map(key => <option key={key}>{key}</option>)}
              </select>
            </label>
            <label className="tsf-field tsf-field-grow"><span>Identifier</span>
              <input required maxLength={128} value={value} onChange={event => setValue(event.target.value)} spellCheck={false} />
            </label>
          </>}
          <div className="tsf-field-action"><Button size="compact" type="submit" variant="primary" disabled={loading}>
            {loading ? 'Scanning…' : 'Scan captures'}
          </Button></div>
        </div>
      </form>
      {initial.source && <p className="tsf-muted-note">Selected capture source · {initial.source}. A new scan uses the full archive.</p>}
      <p className="tsf-muted-note">Archived observations only. Route matches are ordered by prefix length within the displayed results. Missing evidence does not establish a fault.</p>
      {error && <ErrorBanner message={error} />}
      {result && <>
        <p className="tsf-muted-note" role="status">{result.matches} matching observation(s), {result.omitted} omitted. {result.coverage.scanned} source file(s) scanned, {result.coverage.skipped} skipped, {result.coverage.long_lines} oversized line(s). {result.note}</p>
        {result.rows.length ? <DataTable columns={columns} rows={result.rows} ariaLabel="Network observations" resizable
          rowKey={row => `${row.Source}:${row.Line}:${row.Command}`}
          onRowClick={row => onOpenSource(row.Source, row.Line)} />
          : <p className="tsf-muted-note">No matching supported observations were found in the scanned captures.</p>}
      </>}
      <div className="action-row">
        <Button size="compact" type="button" variant="secondary" onClick={() => onSearchEvents('ike,ipsec')}>Search IKE events</Button>
        <Button size="compact" type="button" variant="secondary" onClick={() => onSearchEvents('failover,high-availability,ha1,ha2')}>Search HA events</Button>
      </div>
    </section>
  )
}
