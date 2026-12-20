import { useMemo, useState, type FormEvent } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { KeyValueGrid } from '../../components/common/KeyValueGrid'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { runRouteLookup } from '../source/sourceApi'
import type { RouteLookupResponse } from '../source/types'
import type { ReportRow } from './reportFormatting'
import { extractSimulatorOptions } from './simulatorOptions'
import { RouteEvidencePath } from './relationships/RouteEvidencePath'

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

  const winner = result?.winner ?? null
  const candidates = result?.candidates ?? []
  const uncertain = isFortiGate && result?.selection_status === 'unverified'

  const inputPanel = (
    <form className="fw-sim-form" aria-label="Longest-Prefix-Match route lookup" onSubmit={(e) => void handleSubmit(e)}>
      <div className="fw-sim-grid">
        <label className="fw-sim-field">
          <span>Destination IP</span>
          <input
            type="text"
            value={destIp}
            onChange={(e) => setDestIp(e.target.value)}
            placeholder="e.g. 8.8.8.8 or 10.20.30.5"
            required
          />
        </label>

        {isFortiGate && options.vdoms.length > 1 && (
          <label className="fw-sim-field">
            <span>VDOM</span>
            <select value={vdom} onChange={(e) => setVdom(e.target.value)}>
              <option value="">All VDOMs</option>
              {options.vdoms.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </label>
        )}

        {isCheckpoint && gatewayOptions.length > 0 && <label className="fw-sim-field"><span>Gateway / member</span><select value={gatewayContext} onChange={e => setGatewayContext(e.target.value)}><option value="">All collected contexts</option>{gatewayOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}</select></label>}
        {!isFortiGate && !isJuniper && !isCheckpoint && !isCiscoAsa && (
          <label className="fw-sim-field">
            <span>Virtual / Logical Router</span>
            <select value={virtualRouter} onChange={(e) => setVirtualRouter(e.target.value)}>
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
      </div>
    </form>
  )

  const resultPanel = result && result.valid ? (
    <div className="fw-sim-result" aria-label="Route lookup result">
      {isJuniper || isCheckpoint ? (
        <>
          <div className="fw-sim-note-warn" role="status">{result.warning}</div>
          <div className="fw-sim-verdict-row">
            <div>
              <div className="fw-sim-verdict-label">Configured route candidates for <span className="fw-mono">{result.dest_ip}</span></div>
              <div className="fw-sim-verdict-reason">
                {candidates.length
                  ? `${candidates.length} configured route candidate(s) match this destination. Forwarding selection is not determined from configuration alone.`
                  : 'No matching configured route was found in the modeled source. This does not prove that no operational route exists.'}
              </div>
            </div>
            <span className="fw-badge fw-badge-warn">Configuration only</span>
          </div>
          {candidates.length > 0 && (
            <DataTable
              rows={candidates}
              columns={[
                { key: 'routing_instance', label: isCheckpoint ? 'Gateway / member' : 'Routing Instance', widthPx: 130, mono: true, cellText: (cand) => String(isCheckpoint ? cand.context ?? '-' : cand.routing_instance ?? '-') },
                ...(isCheckpoint ? [{ key: 'type', label: 'Route Type', widthPx: 120, cellText: (cand: (typeof candidates)[number]) => cand.type }] : []),
                { key: 'destination', label: 'Configured Destination', widthPx: 145, mono: true, cellText: (cand) => cand.destination },
                { key: 'prefix_len', label: 'Prefix', widthPx: 60, widthKind: 'short', mono: true, cellText: (cand) => `/${cand.prefix_len}` },
                { key: 'next_hop', label: 'Configured Next Hop / Table', widthPx: 150, mono: true, cellText: (cand) => String(cand.next_hop ?? '-') },
                { key: 'preference', label: isCheckpoint ? 'Priority' : 'Preference', widthPx: 85, widthKind: 'short', mono: true, cellText: (cand) => String((isCheckpoint ? cand.configured_priority : cand.preference) ?? 'unspecified') },
                { key: 'metric', label: isCheckpoint ? 'Interface' : 'Metric', widthPx: 70, widthKind: 'short', mono: true, cellText: (cand) => String((isCheckpoint ? cand.interface : cand.metric) ?? 'unspecified') },
                { key: 'effective_state', label: 'Source State', widthPx: 95, widthKind: 'short', cellText: (cand) => String(cand.effective_state ?? 'CONFIGURED') },
                { key: 'context', label: isCheckpoint ? 'Domain' : 'Context', widthPx: 110, mono: true, cellText: (cand) => String(isCheckpoint ? cand.scope ?? 'Not reported' : cand.context ?? 'root') },
              ] satisfies DataTableColumn<(typeof candidates)[number]>[]}
              rowKey={(cand, idx) => `${cand.routing_instance}-${cand.destination}-${idx}`}
              ariaLabel="Configured route candidates"
              wrapClassName="report-table-wrap"
              tableClassName="report-table fw-table"
            />
          )}
        </>
      ) : (
        <>
      {(result.active_policy_routes ?? 0) > 0 && (
        <div className="fw-sim-note-warn" role="status">
          Note: {result.active_policy_routes} active Policy Route(s) exist and are evaluated before static/connected routes on FortiGate.
        </div>
      )}

      <div className="fw-sim-verdict-row">
        <div>
          <div className="fw-sim-verdict-label">{uncertain ? "Configured route candidates for" : "Best matching configured route for"} <span className="fw-mono">{result.dest_ip}</span></div>
          <div className="fw-sim-verdict-reason">
            {uncertain
              ? `Candidate interfaces: ${result.candidate_interfaces?.join(", ") || "unresolved"}. Live route selection is unverified.`
              : winner
              ? `${winner.type} route ${winner.destination} via ${winner.interface} (${winner.gateway ?? winner.next_hop ?? '-'})`
              : 'No matching connected or static route found in the modeled configuration. Live forwarding is not determined.'}
          </div>
        </div>
        <span className={`fw-badge fw-badge-${uncertain ? 'warn' : winner ? (winner.type === 'Blackhole' ? 'deny' : 'allow') : 'warn'}`}>
          {uncertain ? 'Unverified path' : winner ? `${winner.type} /${winner.prefix_len}` : 'No configured route'}
        </span>
      </div>

      {winner && !uncertain && (vendor === 'fortigate' || vendor === 'palo_alto') && <RouteEvidencePath label="Best matching configured candidate" steps={[
        { label: 'Routing context', value: String(winner.vdom ?? winner.virtual_router ?? 'Not reported') },
        { label: 'Matched prefix', value: winner.destination },
        ...(winner.type === 'Blackhole' ? [{ label: 'Configured action', value: 'Blackhole' }] : [
          { label: 'Reported next hop', value: String(winner.gateway ?? winner.next_hop ?? 'Not reported') },
          { label: 'Reported interface', value: String(winner.interface ?? 'Not reported') },
        ]),
      ]} />}
      {winner && !uncertain && (
        <KeyValueGrid bordered items={[
          ...(winner.virtual_router ? [{ label: 'Router', value: winner.virtual_router, mono: true }] : []),
          ...(winner.vdom ? [{ label: 'VDOM', value: winner.vdom, mono: true }] : []),
          { label: 'Destination', value: winner.destination, mono: true },
          { label: 'Interface', value: winner.interface, mono: true },
          { label: 'Next Hop / Gateway', value: winner.gateway ?? winner.next_hop ?? '-', mono: true },
          { label: isFortiGate ? 'Distance / Priority' : 'AD / Metric', value: isFortiGate ? `${winner.distance ?? 0} / ${winner.priority ?? 0}` : `${winner.ad ?? 0} / ${winner.metric ?? 0}` },
        ]} />
      )}

      {candidates.length > 0 && <h3 className="fw-route-candidates-title">Matching route candidates</h3>}
      {candidates.length > 0 && (
        <DataTable
          rows={candidates}
          columns={[
            { key: 'vdom', label: isFortiGate ? 'VDOM' : isCiscoAsa ? 'Context' : 'Router', widthPx: 90, widthKind: 'short', mono: true, cellText: (cand) => String(cand.vdom ?? cand.context ?? cand.virtual_router ?? '-') },
            { key: 'type', label: 'Type', widthPx: 72, widthKind: 'short', cellText: (cand) => cand.type },
            { key: 'destination', label: 'Destination', widthPx: 130, mono: true, cellText: (cand) => cand.destination },
            { key: 'prefix_len', label: 'Prefix', widthPx: 60, widthKind: 'short', mono: true, cellText: (cand) => `/${cand.prefix_len}` },
            { key: 'gateway', label: isFortiGate ? 'Gateway' : 'Next Hop', widthPx: 130, mono: true, cellText: (cand) => String(cand.gateway ?? cand.next_hop ?? '-') },
            { key: 'interface', label: 'Interface', widthPx: 100, mono: true, cellText: (cand) => cand.interface },
            { key: 'metric', label: isFortiGate ? 'Dist / Prio' : 'AD / Metric', widthPx: 90, widthKind: 'short', mono: true, cellText: (cand) => (isFortiGate ? `${cand.distance ?? 0} / ${cand.priority ?? 0}` : `${cand.ad ?? 0} / ${cand.metric ?? 0}`) },
          ] satisfies DataTableColumn<(typeof candidates)[number]>[]}
          rowKey={(cand, idx) => `${cand.destination}-${cand.interface}-${idx}`}
          ariaLabel="Matching route candidates"
          wrapClassName="report-table-wrap"
          tableClassName="report-table fw-table"
        />
      )}
        </>
      )}
      <p className="fw-route-evidence-note">Based on configuration evidence, not the live routing table or verified packet forwarding.</p>
    </div>
  ) : undefined

  return (
    <section className="fw-route-lookup" aria-label="Route Lookup">
      {onClose && <div className="fw-route-context"><h2>Route Lookup</h2><span>Configuration-wide</span><button type="button" className="secondary-button button-compact" onClick={onClose}>× Close Lookup</button></div>}
    <ToolRunnerTemplate
      title={onClose ? undefined : "Longest-Prefix-Match (LPM) Route Lookup"}
      description={isCheckpoint ? 'Review Gaia static and connected network candidates. Operational forwarding is not inferred.' : isJuniper
        ? 'Review configured Junos static route candidates. Operational route installation and forwarding selection are not inferred.'
        : `Resolve the winning connected or static route for a destination IP against ${isFortiGate ? 'FortiGate interfaces & static routes' : isCiscoAsa ? 'Cisco ASA configured routes' : 'PAN-OS Virtual / Logical Routers'}.`}
      inputPanel={inputPanel}
      resultPanel={resultPanel}
      loading={loading}
      loadingLabel="Looking up route…"
      error={error}
      hideEmptyResult
    />
    </section>
  )
}
