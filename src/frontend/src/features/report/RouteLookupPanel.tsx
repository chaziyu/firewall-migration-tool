import { useMemo, useState, type FormEvent } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { runRouteLookup } from '../source/sourceApi'
import type { RouteLookupResponse } from '../source/types'
import type { ReportRow } from './reportPresentation'
import { extractSimulatorOptions } from './simulatorOptions'

export function RouteLookupPanel({
  vendor,
  sourceEvidence,
  sections,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  sections: ReportRow
}) {
  const isFortiGate = vendor === 'fortigate'
  const isCiscoAsa = vendor === 'cisco_asa'
  const isJuniper = vendor === 'juniper_srx'
  const options = useMemo(() => extractSimulatorOptions(sections), [sections])

  const [destIp, setDestIp] = useState('')
  const [vdom, setVdom] = useState('')
  const [virtualRouter, setVirtualRouter] = useState('all')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RouteLookupResponse | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setLoading(true)
    setError(null)
    try {
      const res = await runRouteLookup(vendor, sourceEvidence, {
        dest_ip: destIp.trim(),
        ...(isFortiGate ? { vdom: vdom || undefined } : isJuniper ? {} : { virtual_router: virtualRouter }),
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

        {!isFortiGate && !isJuniper && !isCiscoAsa && (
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
      {isJuniper ? (
        <>
          <div className="fw-sim-note-warn" role="status">{result.warning}</div>
          <div className="fw-sim-verdict-row">
            <div>
              <div className="fw-sim-verdict-label">Configured static route candidates for <span className="fw-mono">{result.dest_ip}</span></div>
              <div className="fw-sim-verdict-reason">
                {candidates.length
                  ? `${candidates.length} configured route candidate(s) match this destination. Junos forwarding selection is not determined from configuration alone.`
                  : 'No matching configured static route was found in the modeled source. This does not prove that no operational route exists.'}
              </div>
            </div>
            <span className="fw-badge fw-badge-warn">Configuration only</span>
          </div>
          {candidates.length > 0 && (
            <DataTable
              rows={candidates}
              columns={[
                { key: 'routing_instance', label: 'Routing Instance', widthPx: 130, mono: true, cellText: (cand) => String(cand.routing_instance ?? '-') },
                { key: 'destination', label: 'Configured Destination', widthPx: 145, mono: true, cellText: (cand) => cand.destination },
                { key: 'prefix_len', label: 'Prefix', widthPx: 60, widthKind: 'short', mono: true, cellText: (cand) => `/${cand.prefix_len}` },
                { key: 'next_hop', label: 'Configured Next Hop / Table', widthPx: 150, mono: true, cellText: (cand) => String(cand.next_hop ?? '-') },
                { key: 'preference', label: 'Preference', widthPx: 85, widthKind: 'short', mono: true, cellText: (cand) => String(cand.preference ?? 'unspecified') },
                { key: 'metric', label: 'Metric', widthPx: 70, widthKind: 'short', mono: true, cellText: (cand) => String(cand.metric ?? 'unspecified') },
                { key: 'effective_state', label: 'Source State', widthPx: 95, widthKind: 'short', cellText: (cand) => String(cand.effective_state ?? 'CONFIGURED') },
                { key: 'context', label: 'Context', widthPx: 110, mono: true, cellText: (cand) => String(cand.context ?? 'root') },
              ] satisfies DataTableColumn<(typeof candidates)[number]>[]}
              rowKey={(cand, idx) => `${cand.routing_instance}-${cand.destination}-${idx}`}
              rowHeight={30}
              wrapRows={false}
              ariaLabel="Configured Junos route candidates"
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
          <div className="fw-sim-verdict-label">Winning Route for <span className="fw-mono">{result.dest_ip}</span></div>
          <div className="fw-sim-verdict-reason">
            {winner
              ? `${winner.type} route ${winner.destination} via ${winner.interface} (${winner.gateway ?? winner.next_hop ?? '-'})`
              : 'No matching connected or static route found (packet would be dropped).'}
          </div>
        </div>
        <span className={`fw-badge fw-badge-${winner ? (winner.type === 'Blackhole' ? 'deny' : 'allow') : 'deny'}`}>
          {winner ? `${winner.type} /${winner.prefix_len}` : 'No Route'}
        </span>
      </div>

      {winner && (
        <dl className="fw-sim-kv">
          {winner.virtual_router && (
            <div className="fw-sim-kv-item"><dt>Router</dt><dd className="fw-mono">{winner.virtual_router}</dd></div>
          )}
          {winner.vdom && (
            <div className="fw-sim-kv-item"><dt>VDOM</dt><dd className="fw-mono">{winner.vdom}</dd></div>
          )}
          <div className="fw-sim-kv-item"><dt>Destination</dt><dd className="fw-mono">{winner.destination}</dd></div>
          <div className="fw-sim-kv-item"><dt>Interface</dt><dd className="fw-mono">{winner.interface}</dd></div>
          <div className="fw-sim-kv-item"><dt>Next Hop / Gateway</dt><dd className="fw-mono">{winner.gateway ?? winner.next_hop ?? '-'}</dd></div>
          <div className="fw-sim-kv-item">
            <dt>{isFortiGate ? 'Distance / Priority' : 'AD / Metric'}</dt>
            <dd className="fw-mono">{isFortiGate ? `${winner.distance ?? 0} / ${winner.priority ?? 0}` : `${winner.ad ?? 0} / ${winner.metric ?? 0}`}</dd>
          </div>
        </dl>
      )}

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
          rowHeight={30}
          wrapRows={false}
          rowClassName={(_cand, idx) => (idx === 0 ? 'row-success' : '')}
          ariaLabel="Matching route candidates"
          wrapClassName="report-table-wrap"
          tableClassName="report-table fw-table"
        />
      )}
        </>
      )}
    </div>
  ) : undefined

  return (
    <ToolRunnerTemplate
      title="Longest-Prefix-Match (LPM) Route Lookup"
      description={isJuniper
        ? 'Review configured Junos static route candidates. Operational route installation and forwarding selection are not inferred.'
        : `Resolve the winning connected or static route for a destination IP against ${isFortiGate ? 'FortiGate interfaces & static routes' : 'PAN-OS Virtual / Logical Routers'}.`}
      inputPanel={inputPanel}
      resultPanel={resultPanel}
      loading={loading}
      loadingLabel="Looking up route…"
      error={error}
      hideEmptyResult
    />
  )
}
