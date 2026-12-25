import { useMemo, useState, type FormEvent } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { PropertyTable } from '../../components/common/PropertyTable'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { runRouteLookup } from '../source/sourceApi'
import type { RouteCandidate, RouteLookupResponse } from '../source/types'
import type { ReportRow } from './reportFormatting'
import { extractSimulatorOptions } from './simulatorOptions'
import { writeCsvRows } from './reportCsv'

const NOT_REPORTED = 'Not reported'

function display(value: unknown): string {
  return value == null || value === '' || value === '-' ? NOT_REPORTED : String(value)
}

function routeContext(row: RouteCandidate, vendor: string): string {
  if (vendor === 'fortigate') return display(row.vdom)
  if (vendor === 'palo_alto') return display(row.virtual_router)
  if (vendor === 'cisco_asa') return display(row.context ?? row.virtual_router)
  if (vendor === 'juniper_srx') return [row.context || 'root', display(row.routing_instance)].join(' · ')
  return [row.scope, row.gateway_context ?? row.context, row.routing_instance].map(display).join(' · ')
}

function contextLabel(vendor: string): string {
  return vendor === 'fortigate' ? 'VDOM' : vendor === 'palo_alto' ? 'Router' : vendor === 'cisco_asa' ? 'Context' : vendor === 'juniper_srx' ? 'Context / Routing instance' : 'Gateway / Member / Routing instance'
}

function routePreference(row: RouteCandidate, vendor: string): string {
  if (vendor === 'fortigate') return [row.distance, row.priority].map(display).join(' / ')
  if (vendor === 'juniper_srx') return [row.preference, row.metric].map(display).join(' / ')
  if (vendor === 'checkpoint') return display(row.configured_priority)
  return [row.ad, row.metric].map(display).join(' / ')
}

function preferenceLabel(vendor: string): string {
  return vendor === 'fortigate' ? 'Distance / Priority' : vendor === 'juniper_srx' ? 'Preference / Metric' : vendor === 'checkpoint' ? 'Priority' : 'AD / Metric'
}

function candidateKey(row: RouteCandidate, vendor: string): string {
  return JSON.stringify([routeContext(row, vendor), row.type, row.destination, row.interface, row.gateway ?? row.next_hop, routePreference(row, vendor), row.route_id, row.route_name])
}

export function RouteLookupResult({ result, vendor, gatewayLabels = new Map() }: {
  result: RouteLookupResponse
  vendor: string
  gatewayLabels?: Map<string, string>
}) {
  const candidates = result.candidates ?? []
  const candidateOnly = vendor === 'juniper_srx' || vendor === 'checkpoint' || result.selection_status === 'CONFIGURED_CANDIDATES_ONLY'
  const groups = new Map<string, RouteCandidate[]>()
  for (const candidate of candidates) {
    const key = routeContext(candidate, vendor)
    const rows = groups.get(key) ?? []
    rows.push(candidate)
    groups.set(key, rows)
  }
  const multipleContexts = groups.size > 1
  const winner = !candidateOnly && !multipleContexts ? result.winner : null
  // The FortiGate response supplies equal-ranked candidates explicitly. Other
  // ranked readers use the same prefix / AD / metric sort key within one context.
  const best = !winner ? [] : vendor === 'fortigate'
    ? result.best_candidates ?? (result.selection_status === 'unverified' ? [] : [winner])
    : candidates.filter(row => row.prefix_len === winner.prefix_len && row.ad === winner.ad && row.metric === winner.metric)
  const bestKeys = new Set(best.map(row => candidateKey(row, vendor)))
  const rankAvailable = bestKeys.size > 0
  const singleBest = best.length === 1 ? best[0] : null
  const rank = (row: RouteCandidate) => !rankAvailable ? '' : bestKeys.has(candidateKey(row, vendor))
    ? best.length > 1 ? 'Equal rank' : 'Best match'
    : 'Lower rank'

  function contextText(row: RouteCandidate): string {
    if (vendor !== 'checkpoint') return routeContext(row, vendor)
    // Gateway context IDs contain domain, gateway and member identity.
    const label = row.gateway_context ? gatewayLabels.get(row.gateway_context) ?? row.gateway_context : display(row.context)
    return [label, display(row.routing_instance)].join(' · ')
  }

  const columns: DataTableColumn<RouteCandidate>[] = [
    ...(rankAvailable ? [{ key: 'match', label: 'Match', widthPx: 95, widthKind: 'short' as const, cellText: rank, isMuted: (row: RouteCandidate) => !bestKeys.has(candidateKey(row, vendor)) }] : []),
    { key: 'context', label: contextLabel(vendor), widthPx: vendor === 'checkpoint' || vendor === 'juniper_srx' ? 190 : 90, mono: true, cellText: contextText },
    { key: 'type', label: 'Type', widthPx: candidateOnly ? 145 : 90, cellText: row => row.type },
    { key: 'destination', label: 'Destination', widthPx: 140, mono: true, cellText: row => row.destination },
    { key: 'interface', label: 'Interface', widthPx: 120, mono: true, cellText: row => display(row.interface) },
    { key: 'next_hop', label: vendor === 'juniper_srx' ? 'Next hop / Table' : 'Next hop / Gateway', widthPx: 150, mono: true, cellText: row => display(row.gateway ?? row.next_hop) },
    { key: 'preference', label: preferenceLabel(vendor), widthPx: 120, mono: true, cellText: row => routePreference(row, vendor) },
    ...(candidateOnly ? [{ key: 'effective_state', label: 'Source state', widthPx: 110, cellText: (row: RouteCandidate) => display(row.effective_state) }] : []),
  ]

  const title = !candidates.length ? 'No configured match'
    : multipleContexts ? 'Matching routes in multiple contexts'
    : candidateOnly ? 'Configured route candidates'
    : best.length > 1 ? 'Multiple best configured candidates'
    : singleBest?.type.toLowerCase() === 'blackhole' ? 'Configured blackhole candidate'
    : singleBest ? 'Best configured candidate'
    : 'Configured route candidates'
  const interfaces = [...new Set(best.map(row => row.interface).filter(value => value && value !== '-' && value !== 'blackhole'))]
  const warnings = [
    ...(result.dynamic_routing ? ['Dynamic routing is configured; learned routes may differ.'] : []),
    ...(result.ambiguous ? ['Multiple or unresolved paths may affect selection.'] : []),
    ...((result.active_policy_routes ?? 0) > 0 ? [`${result.active_policy_routes} enabled policy route(s) may take precedence; destination-only lookup does not evaluate them.`] : []),
    ...(result.selection_status === 'unverified' && !result.dynamic_routing && !result.ambiguous && !result.unresolved_routes?.length ? ['Configured selection is uncertain.'] : []),
  ]
  const unresolved = result.unresolved_routes ?? []

  function downloadCsv() {
    writeCsvRows(
      columns.map(col => col.key),
      candidates.map(row => Object.fromEntries(columns.map(col => [col.key, col.cellText?.(row) ?? '']))),
      `route-lookup-${vendor}.csv`,
      key => columns.find(col => col.key === key)?.label ?? key,
    )
  }

  return (
    <div className="fw-sim-result" aria-label="Route lookup result">
      <div className="fw-sim-verdict-row">
        <div>
          <h3 className="fw-sim-section-heading">{title}</h3>
          <div className="fw-sim-evidence-label">Destination: <span className="fw-mono">{result.dest_ip}</span></div>
        </div>
        <span className={singleBest?.type.toLowerCase() === 'blackhole' ? 'inventory-tone-deny' : 'inventory-tone-neutral'}>Configuration only</span>
      </div>
      {singleBest && <PropertyTable items={[
        { label: 'Interface', value: display(singleBest.interface), mono: true },
        { label: 'Matched destination', value: singleBest.destination, mono: true },
        { label: 'Next hop / Gateway', value: display(singleBest.gateway ?? singleBest.next_hop), mono: true },
        { label: contextLabel(vendor), value: contextText(singleBest), mono: true },
      ]} />}
      {best.length > 1 && <PropertyTable items={[
        { label: 'Candidate interfaces', value: interfaces.join(', ') || NOT_REPORTED, mono: true },
        { label: 'Equal-ranked candidates', value: best.length },
      ]} />}
      {multipleContexts && <p className="fw-route-evidence-note">Matches belong to independent routing contexts; no global best route is inferred.</p>}
      {!candidates.length && <p className="fw-route-evidence-note">No matching route was found in the modeled source. An operational route may still exist.</p>}
      {warnings.length > 0 && <div className="fw-sim-inline-notice" role="status">{warnings.join(' ')}</div>}
      {unresolved.length > 0 && <details className="fw-sim-details"><summary>Unresolved route evidence ({unresolved.length})</summary><ul>{unresolved.map(message => <li key={message}>{message}</li>)}</ul></details>}
      {candidates.length > 0 && <>
        <div className="fw-sim-verdict-row">
          <h4 className="fw-route-candidates-title">Matching routes ({candidates.length})</h4>
          <button type="button" className="secondary-button button-compact" onClick={downloadCsv}>CSV</button>
        </div>
        {[...groups.entries()].map(([key, rows]) => <div className="fw-route-group" key={key}>
          {multipleContexts && <h4 className="fw-route-candidates-title">{contextText(rows[0])}</h4>}
          <DataTable
            rows={rows}
            columns={columns}
            rowKey={(row, index) => candidateKey(row, vendor) + '-' + index}
            rowClassName={row => bestKeys.has(candidateKey(row, vendor)) ? 'fw-route-best' : ''}
            ariaLabel={multipleContexts ? 'Matching routes — ' + contextText(rows[0]) : 'Matching route candidates'}
            wrapClassName="report-table-wrap"
            tableClassName="report-table fw-table"
            resizable
          />
        </div>)}
      </>}
      <p className="fw-route-evidence-note">{result.warning || 'Based on uploaded configuration; live route installation and packet forwarding are not verified.'}</p>
    </div>
  )
}

export function RouteLookupPanel({
  vendor,
  sourceEvidence,
  sections,
  onClose,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  sections: ReportRow
  onClose?: () => void
}) {
  const isFortiGate = vendor === 'fortigate'
  const isCiscoAsa = vendor === 'cisco_asa'
  const isJuniper = vendor === 'juniper_srx'
  const isCheckpoint = vendor === 'checkpoint'
  const gatewayOptions = useMemo(() => {
    if (!isCheckpoint) return []
    const values = new Map<string, string>()
    for (const key of ['routes', 'interfaces']) {
      const rows = sections[key]
      if (!Array.isArray(rows)) continue
      for (const row of rows) {
        if (typeof row?.gateway_context === 'string') values.set(row.gateway_context, [row.scope, row.gateway_owner ?? row.device, row.cluster_member].filter(Boolean).join(' · '))
      }
    }
    return [...values].map(([id, label]) => ({ id, label: label || id }))
  }, [sections, isCheckpoint])
  const [gatewayContext, setGatewayContext] = useState('')
  const options = useMemo(() => extractSimulatorOptions(sections), [sections])

  const [destIp, setDestIp] = useState('')
  const [vdom, setVdom] = useState('')
  const [virtualRouter, setVirtualRouter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RouteLookupResponse | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    if (loading) return
    setLoading(true)
    setResult(null)
    setError(null)
    try {
      const res = await runRouteLookup(vendor, sourceEvidence, {
        dest_ip: destIp.trim(),
        ...(isFortiGate ? { vdom: vdom || undefined } : isCheckpoint ? { gateway_context: gatewayContext || undefined } : isJuniper ? {} : { virtual_router: virtualRouter }),
      })
      if (!res.valid) {
        setError(res.error || 'Invalid destination IP address.')
        setResult(null)
      } else {
        setResult(res)
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Route lookup failed')
    } finally {
      setLoading(false)
    }
  }

  function clearResult() {
    setResult(null)
    setError(null)
  }

  function reset() {
    setDestIp('')
    setVdom('')
    setVirtualRouter('all')
    setGatewayContext('')
    clearResult()
  }

  const inputPanel = (
    <form className="fw-sim-form fw-route-form" aria-label="Route lookup" onSubmit={handleSubmit}>
      <div className="fw-sim-grid">
        <label className="fw-sim-field">
          <span>Destination IP</span>
          <input
            type="text"
            value={destIp}
            disabled={loading}
            onChange={(e) => { setDestIp(e.target.value); clearResult() }}
            placeholder="e.g. 8.8.8.8 or 10.20.30.5"
            required
          />
        </label>

        {isFortiGate && options.vdoms.length > 1 && (
          <label className="fw-sim-field">
            <span>VDOM</span>
            <select value={vdom} disabled={loading} onChange={(e) => { setVdom(e.target.value); clearResult() }}>
              <option value="">All VDOMs</option>
              {options.vdoms.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </label>
        )}

        {isCheckpoint && gatewayOptions.length > 0 && <label className="fw-sim-field"><span>Gateway / member</span><select value={gatewayContext} disabled={loading} onChange={e => { setGatewayContext(e.target.value); clearResult() }}><option value="">All collected contexts</option>{gatewayOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}</select></label>}
        {!isFortiGate && !isJuniper && !isCheckpoint && !isCiscoAsa && (
          <label className="fw-sim-field">
            <span>Virtual / Logical Router</span>
            <select value={virtualRouter} disabled={loading} onChange={(e) => { setVirtualRouter(e.target.value); clearResult() }}>
              <option value="all">All Routers</option>
              {options.virtualRouters.map((vr) => <option key={vr} value={vr}>{vr}</option>)}
            </select>
          </label>
        )}
      </div>

      <div className="fw-sim-actions">
        <button type="submit" className="primary-button button-compact" disabled={loading || !destIp.trim()}>
          {loading ? 'Looking up…' : 'Lookup Route'}
        </button>
        <button type="button" className="secondary-button button-compact" onClick={reset} disabled={loading}>Reset</button>
      </div>
    </form>
  )

  return (
    <ToolRunnerTemplate
      className="fw-route-lookup"
      title="Route Lookup"
      description={!result ? 'Search matching routes in the uploaded configuration.' : undefined}
      actions={onClose && <button type="button" className="secondary-button button-compact" onClick={onClose}>× Close Lookup</button>}
      inputPanel={inputPanel}
      resultPanel={result?.valid ? <RouteLookupResult result={result} vendor={vendor} gatewayLabels={new Map(gatewayOptions.map(option => [option.id, option.label]))} /> : undefined}
      loading={loading}
      loadingLabel="Looking up route…"
      error={error}
      hideEmptyResult
    />
  )
}
