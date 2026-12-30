import { useMemo, useState, type FormEvent } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { FormGrid } from '../../components/common/FormGrid'
import { PropertyTable } from '../../components/common/PropertyTable'
import { Button } from '../../components/common/Button'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { runRouteLookup } from '../source/sourceApi'
import type { RouteCandidate, RouteLookupResponse } from '../source/types'
import { asRows, type ReportRow } from './reportFormatting'
import { ReportDetails } from './ReportDetails'
import { extractSimulatorOptions } from './simulatorOptions'
import { writeCsvRows } from './reportCsv'

const NOT_REPORTED = 'Not reported'

function display(value: unknown): string {
  return value == null || value === '' || value === '-' ? NOT_REPORTED : String(value)
}

function routeContext(row: RouteCandidate, vendor: string): string {
  if (vendor === 'fortigate') return [display(row.vdom), `VRF ${row.vrf ?? 0}`].join(' · ')
  if (vendor === 'palo_alto') return [row.scope, display(row.virtual_router)].filter(Boolean).join(' · ')
  if (vendor === 'cisco_asa') return display(row.context ?? row.virtual_router)
  if (vendor === 'juniper_srx') return [row.context || 'root', display(row.routing_instance)].join(' · ')
  return [row.scope, row.gateway_context ?? row.context, row.routing_instance].map(display).join(' · ')
}

function contextLabel(vendor: string): string {
  return vendor === 'fortigate' ? 'VDOM / VRF' : vendor === 'palo_alto' ? 'Router' : vendor === 'cisco_asa' ? 'Context' : vendor === 'juniper_srx' ? 'Context / Routing instance' : 'Gateway / Member / Routing instance'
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

// Route candidates carry names, not object IDs. Require a unique, context-matched
// interface from the loaded report; never resolve a zone, unknown or duplicate name.
function routeInterfaceTarget(candidate: RouteCandidate, vendor: string, sections: ReportRow): ReportRow | undefined {
  if (!candidate.interface || ['-', 'blackhole'].includes(candidate.interface.toLowerCase())) return undefined
  const matches = asRows(sections.interfaces).filter(row => {
    if (row.name !== candidate.interface) return false
    if (vendor === 'fortigate') return !!candidate.vdom && (row.vdom ?? row.scope) === candidate.vdom && Number(row.vrf ?? 0) === (candidate.vrf ?? 0)
    if (vendor === 'palo_alto') return !!candidate.virtual_router && row.virtual_router === candidate.virtual_router
    if (vendor === 'cisco_asa') return !!candidate.context && (row.context ?? row.scope) === candidate.context
    if (vendor === 'juniper_srx') return !!candidate.context && (row.context ?? row.scope) === candidate.context
      && !!candidate.routing_instance && row.routing_instance === candidate.routing_instance
    if (vendor === 'checkpoint') return !!candidate.gateway_context && row.gateway_context === candidate.gateway_context
      && (!candidate.routing_instance || row.routing_instance === candidate.routing_instance)
    return false
  })
  return matches.length === 1 ? matches[0] : undefined
}

export function RouteLookupResult({ result, vendor, gatewayLabels = new Map(), sections = {}, sourceEvidence }: {
  result: RouteLookupResponse
  vendor: string
  gatewayLabels?: Map<string, string>
  sections?: ReportRow
  sourceEvidence?: SourceEvidence
}) {
  const [inspector, setInspector] = useState<ReportRow | null>(null)
  const candidates = result.candidates ?? []
  const candidateOnly = vendor === 'juniper_srx' || vendor === 'checkpoint' || result.selection_status === 'CONFIGURED_CANDIDATES_ONLY'
  const groups = new Map<string, RouteCandidate[]>()
  for (const candidate of candidates) {
    const key = routeContext(candidate, vendor)
    const rows = groups.get(key) ?? []
    rows.push(candidate)
    groups.set(key, rows)
  }
  const multipleContexts = groups.size > 1 || result.multiple_contexts === true
  const winner = !candidateOnly && !multipleContexts ? result.winner : null
  // The FortiGate response supplies equal-ranked candidates explicitly. Other
  // ranked readers use the same prefix / AD / metric sort key within one context.
  const best = !winner ? [] : result.best_candidates ?? (vendor === 'fortigate'
    ? (result.selection_status === 'unverified' ? [] : [winner])
    : candidates.filter(row => row.prefix_len === winner.prefix_len && row.ad === winner.ad && row.metric === winner.metric))
  const bestKeys = new Set(best.map(row => candidateKey(row, vendor)))
  const rankAvailable = bestKeys.size > 0
  const singleBest = best.length === 1 ? best[0] : null
  const rank = (row: RouteCandidate) => row.effective_state === 'CONDITIONAL_ONLY' ? 'Conditional' : !rankAvailable ? '' : bestKeys.has(candidateKey(row, vendor))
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
    { key: 'interface', label: 'Interface', widthPx: 120, mono: true, cellText: row => display(row.interface),
      renderCell: (row, _index, text) => {
        const target = routeInterfaceTarget(row, vendor, sections)
        return target ? <Button type="button" variant="text" size="compact" aria-label={`View interface ${row.interface}`} onClick={() => setInspector(target)}>{text}</Button> : text
      } },
    { key: 'next_hop', label: vendor === 'juniper_srx' ? 'Next hop / Table' : 'Next hop / Gateway', widthPx: 150, mono: true, cellText: row => display(row.gateway ?? row.next_hop) },
    { key: 'preference', label: preferenceLabel(vendor), widthPx: 120, mono: true, cellText: row => routePreference(row, vendor) },
    ...(candidates.some(row => row.next_hop_state) ? [{ key: 'next_hop_state', label: 'Next-hop evidence', widthPx: 175, cellText: (row: RouteCandidate) => display(row.next_hop_state) }] : []),
    ...(candidateOnly || candidates.some(row => row.effective_state && row.effective_state !== 'CONFIGURED') ? [{ key: 'effective_state', label: 'Source state', widthPx: 110, cellText: (row: RouteCandidate) => display(row.effective_state) }] : []),
  ]

  const title = !candidates.length ? 'No configured route match'
    : multipleContexts ? 'Routes across multiple contexts'
    : candidateOnly ? 'Configured route candidates'
    : best.length > 1 ? `${best.length} equal-ranked route candidates`
    : singleBest?.type.toLowerCase() === 'blackhole' ? 'Configured blackhole route'
    : singleBest ? 'Best configured route'
    : 'Configured route candidates'
  const prefixes = [...new Set(best.map(row => row.destination))]
  const prefixText = (prefix: string) => prefix === '0.0.0.0/0' || prefix === '::/0' ? prefix + ' (Default route)' : prefix
  const interfaces = [...new Set(best.map(row => row.interface).filter(value => value && value !== '-' && value !== 'blackhole'))]
  const warnings = [
    ...(result.dynamic_routing ? ['Dynamic routing is configured; learned routes may differ.'] : []),
    ...(best.length > 1 && best.some(row => /sd-wan/i.test(row.type)) ? ['Equal-ranked SD-WAN candidates do not establish active forwarding; applicable SD-WAN rules and runtime member selection are not evaluated.'] : []),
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
        </div>
        <span className="fw-sim-evidence-label">Configuration only</span>
      </div>
      {singleBest && <PropertyTable items={[
        { label: 'Matched prefix', value: prefixText(singleBest.destination), mono: true },
        { label: 'Interface', value: display(singleBest.interface), mono: true },
        { label: 'Next hop / Gateway', value: display(singleBest.gateway ?? singleBest.next_hop), mono: true },
        { label: contextLabel(vendor), value: contextText(singleBest), mono: true },
      ]} />}
      {best.length > 1 && <PropertyTable items={[
        { label: 'Matched prefix', value: prefixes.map(prefixText).join(', '), mono: true },
        { label: 'Candidate interfaces', value: interfaces.join(', ') || NOT_REPORTED, mono: true },
        { label: contextLabel(vendor), value: contextText(best[0]), mono: true },
      ]} />}
      {multipleContexts && <p className="fw-route-evidence-note">Matches belong to independent routing contexts; no global best route is inferred.</p>}
      {!candidates.length && <p className="fw-route-evidence-note">No matching route was found in the modeled source. An operational route may still exist.</p>}
      {candidates.length > 0 && <>
        <div className="fw-sim-verdict-row">
          <h4 className="fw-route-candidates-title">Matching routes ({candidates.length})</h4>
          <Button type="button" variant="secondary" size="compact" onClick={downloadCsv}>CSV</Button>
        </div>
        {[...groups.entries()].map(([key, rows]) => <div className="fw-route-group" key={key}>
          {multipleContexts && <h4 className="fw-route-candidates-title">{contextText(rows[0])}</h4>}
          <DataTable
            rows={rows}
            layout="flow"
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
      {warnings.length > 0 && <div className="fw-sim-inline-notice" role="status">
        <strong>Route selection limitations</strong>
        <ul>{warnings.map(message => <li key={message}>{message}</li>)}</ul>
      </div>}
      {best.some(row => row.next_hop_evidence?.length) && <details className="fw-sim-details"><summary>Configured next-hop dependencies</summary>
        {best.filter(row => row.next_hop_evidence?.length).map((row, index) => <p key={index}>{display(row.interface)} · {row.next_hop_state}: {row.next_hop_evidence?.map(hop => `${hop.address} via ${hop.prefix} (${hop.interface})`).join(' → ')}</p>)}
        <p>Dependency evidence does not establish recursive installation or gateway reachability.</p>
      </details>}
      {unresolved.length > 0 && <details className="fw-sim-details"><summary>Unresolved route evidence ({unresolved.length})</summary><ul>{unresolved.map(message => <li key={message}>{message}</li>)}</ul></details>}
      <p className="fw-route-evidence-note">{result.warning || 'Live route installation and packet forwarding are not verified.'}</p>
      {inspector && <ReportDetails sourceEvidence={sourceEvidence} row={inspector} subsection="interfaces" vendor={vendor} onClose={() => setInspector(null)} />}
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
  const [vrf, setVrf] = useState('')
  const [context, setContext] = useState('')
  const [instance, setInstance] = useState('')
  const scopedRows = [...asRows(sections.interfaces), ...asRows(sections.routes)]
  const vrfs = [...new Set(scopedRows.filter(row => !vdom || row.vdom === vdom).map(row => Number(row.vrf ?? 0)))].filter(Number.isInteger).sort((a,b) => a-b)
  const contexts = [...new Set(scopedRows.map(row => String(row.context ?? row.source_context ?? row.scope ?? '')).filter(Boolean))].sort()
  const instances = [...new Set(scopedRows.filter(row => !isCheckpoint || !gatewayContext || row.gateway_context === gatewayContext).map(row => String(row.routing_instance ?? (isCheckpoint ? '' : 'default'))).filter(Boolean))].sort()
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
        ...(isFortiGate ? { vdom: vdom || undefined, vrf: vrf === '' ? undefined : Number(vrf) } : isCheckpoint ? { gateway_context: gatewayContext || undefined, routing_instance: instance || undefined } : isJuniper ? { routing_instance: instance || undefined } : isCiscoAsa ? { context: context || undefined } : { virtual_router: virtualRouter }),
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
    setVrf('')
    setContext('')
    setInstance('')
    setVirtualRouter('all')
    setGatewayContext('')
    clearResult()
  }

  const inputPanel = (
    <form className="fw-sim-form fw-route-form" aria-label="Route lookup" onSubmit={handleSubmit}>
      <FormGrid className="fw-sim-grid">
        <label className="ui-form-field">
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
          <label className="ui-form-field">
            <span>VDOM</span>
            <select value={vdom} disabled={loading} onChange={(e) => { setVdom(e.target.value); setVrf(''); clearResult() }}>
              <option value="">All VDOMs</option>
              {options.vdoms.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </label>
        )}

        {isFortiGate && vrfs.length > 1 && <label className="ui-form-field"><span>VRF</span><select value={vrf} disabled={loading} onChange={e => { setVrf(e.target.value); clearResult() }}><option value="">All VRFs</option>{vrfs.map(id => <option key={id} value={id}>{id}</option>)}</select></label>}
        {isCiscoAsa && contexts.length > 1 && <label className="ui-form-field"><span>Security context</span><select value={context} disabled={loading} onChange={e => { setContext(e.target.value); clearResult() }}><option value="">All contexts</option>{contexts.map(id => <option key={id} value={id}>{id}</option>)}</select></label>}
        {(isJuniper || isCheckpoint) && instances.length > 1 && <label className="ui-form-field"><span>Routing instance</span><select value={instance} disabled={loading} onChange={e => { setInstance(e.target.value); clearResult() }}><option value="">All instances</option>{instances.map(id => <option key={id} value={id}>{id}</option>)}</select></label>}
        {isCheckpoint && gatewayOptions.length > 0 && <label className="ui-form-field"><span>Gateway / member</span><select value={gatewayContext} disabled={loading} onChange={e => { setGatewayContext(e.target.value); setInstance(''); clearResult() }}><option value="">All collected contexts</option>{gatewayOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}</select></label>}
        {!isFortiGate && !isJuniper && !isCheckpoint && !isCiscoAsa && (
          <label className="ui-form-field">
            <span>Virtual / Logical Router</span>
            <select value={virtualRouter} disabled={loading} onChange={(e) => { setVirtualRouter(e.target.value); clearResult() }}>
              <option value="all">All Routers</option>
              {options.virtualRouters.map((vr) => <option key={vr} value={vr}>{vr}</option>)}
            </select>
          </label>
        )}
      </FormGrid>

      <div className="fw-sim-actions">
        <Button type="submit" variant="primary" size="compact" disabled={loading || !destIp.trim()}>
          {loading ? 'Looking up…' : 'Lookup Route'}
        </Button>
        <Button type="button" variant="secondary" size="compact" onClick={reset} disabled={loading}>Reset</Button>
      </div>
    </form>
  )

  return (
    <ToolRunnerTemplate
      className="fw-route-lookup"
      title="Route Lookup"
      description={!result ? 'Search matching routes in the uploaded configuration.' : undefined}
      actions={onClose && <Button type="button" variant="secondary" size="compact" onClick={onClose}>← Back to network</Button>}
      inputPanel={inputPanel}
      resultPanel={result?.valid ? <RouteLookupResult result={result} vendor={vendor} sections={sections} sourceEvidence={sourceEvidence} gatewayLabels={new Map(gatewayOptions.map(option => [option.id, option.label]))} /> : undefined}
      loading={loading}
      loadingLabel="Looking up route…"
      error={error}
      hideEmptyResult
    />
  )
}
