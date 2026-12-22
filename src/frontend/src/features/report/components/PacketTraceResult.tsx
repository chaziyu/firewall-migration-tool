import { useState } from 'react'
import { PropertyTable } from '../../../components/common/PropertyTable'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { PacketTraceResponse } from '../../source/types'
import type { ReportRow } from '../reportFormatting'
import { packetTraceInspectorTargets, packetTracePresentation, type TraceInspectorTarget } from '../presentation/packetTraceResult'
import { ReportDetails } from '../ReportDetails'

function stepTone(tone: string) {
  return tone === 'success' ? 'allow' : tone === 'danger' ? 'deny' : tone === 'warn' ? 'warn' : 'neutral'
}

export function PacketTraceResult({ result, sections, sourceEvidence, vdom = '' }: {
  result: PacketTraceResponse
  sections: ReportRow
  sourceEvidence?: SourceEvidence
  vdom?: string
}) {
  const [inspector, setInspector] = useState<TraceInspectorTarget | null>(null)
  const view = packetTracePresentation(result)
  const targets = packetTraceInspectorTargets(result, sections, vdom)
  const steps = result.steps ?? []
  const valueWithInspector = (value: string | undefined, target: TraceInspectorTarget | undefined, label: string) =>
    <span className="fw-sim-inspect-value"><span>{value && value !== '-' ? value : 'Not determined'}</span>{target &&
      <button type="button" className="secondary-button button-compact fw-sim-inspect" onClick={() => setInspector(target)}>View {label}</button>}</span>
  return (
    <div className="fw-sim-result" aria-label="Packet trace result">
      <div className="fw-sim-verdict-row">
        <div>
          <h3 className={`fw-sim-result-heading inventory-tone-${view.tone}`}>{view.title}</h3>
          <div className="fw-sim-verdict-reason">{result.policy || 'No policy decision reported'}{targets.policy &&
            <button type="button" className="secondary-button button-compact fw-sim-inspect" onClick={() => setInspector(targets.policy!)}>View policy</button>}</div>
        </div>
        <span className="fw-sim-evidence-label">Offline result</span>
      </div>
      <ol className="fw-trace-path" aria-label="Packet endpoints and modeled disposition">
        <li><small>Source</small><strong>{result.src || 'Not reported'}</strong></li>
        <li><small>Ingress candidate</small><strong>{result.ingress && result.ingress !== '-' ? result.ingress : 'Not determined'}</strong></li>
        <li><small>Modeled disposition</small><strong>{view.trafficType}</strong></li>
        <li><small>{view.local ? 'Local target' : 'Reported destination'}</small><strong>{result.dst || 'Not reported'}</strong></li>
      </ol>
      <PropertyTable items={[
        { label: 'Ingress interface', value: valueWithInspector(result.ingress, targets.ingress, 'interface') },
        { label: view.destinationLabel, value: valueWithInspector(view.destination, targets.destination, 'interface') },
        ...(result.ingress_candidates?.length ? [{ label: 'Reverse-route candidates', value: result.ingress_candidates.join(', '), wide: true }] : []),
        { label: 'NAT', value: result.nat ?? 'Not reported' },
        { label: 'Return path', value: result.return_path || (view.verdict === 'INDETERMINATE' && !steps.some(step => /return path/i.test(step.stage)) ? 'Not evaluated — trace incomplete' : 'Not reported'), wide: true },
      ]} />
      {view.ingressUnresolved && !!result.ingress_candidates?.length && <p className="fw-sim-inline-notice">Select the actual incoming interface above and trace again. Reverse-route candidates are not verified live ingress interfaces.</p>}
      {!!result.warnings?.length && (
        <div className="fw-sim-inline-notice" role="status">
          <strong>Limitations ({result.warnings.length})</strong>
          <ul>{result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>
        </div>
      )}
      {steps.length > 0 && <section className="fw-sim-processing" aria-label="Processing details">
        <h3 className="fw-sim-section-heading">Processing details</h3>
        <div className="fw-sim-prose-table">
          <table aria-label="Packet trace stages">
            <colgroup><col className="fw-trace-stage-col" /><col className="fw-trace-outcome-col" /><col /></colgroup>
            <thead><tr><th scope="col">Stage</th><th scope="col">Result</th><th scope="col">Details</th></tr></thead>
            <tbody>{steps.map((step, index) => <tr key={`${step.step}-${step.stage}-${index}`}>
              <th scope="row"><span className="fw-trace-stage-number">{step.step}.</span> {step.stage}</th>
              <td><span className={`inventory-tone-${stepTone(step.tone)}`}>{step.outcome}</span></td>
              <td>{step.details}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </section>}
      <p className="fw-route-evidence-note">Configuration-derived evaluation, not a live packet capture or verified forwarding path.</p>
      {inspector && <ReportDetails sourceEvidence={sourceEvidence} row={inspector.row} subsection={inspector.section} vendor={result.vendor} onClose={() => setInspector(null)} />}
    </div>
  )
}
