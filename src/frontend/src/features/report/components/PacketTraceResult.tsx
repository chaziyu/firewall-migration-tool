import { useState } from 'react'
import { PropertyTable } from '../../../components/common/PropertyTable'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { PacketTraceResponse } from '../../source/types'
import type { ReportRow } from '../reportFormatting'
import { packetTraceInspectorTargets, packetTracePresentation, type TraceInspectorTarget } from '../presentation/packetTraceResult'
import { ReportDetails } from '../ReportDetails'
import { NetworkSymbol } from '../relationships/NetworkSymbol'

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
  const stopped = ['DENY', 'DROP', 'INDETERMINATE'].includes(view.verdict)
  const pathMode = view.local ? 'local' : view.l2 ? 'layer2' : stopped ? 'stopped' : 'forwarding'
  const pathStatus = view.local ? 'Local destination' : view.l2 ? 'Same-subnet candidate' : stopped ? 'Forwarding not established' : 'Configured forwarding candidate'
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
      <ol className="fw-trace-path" aria-label="Packet endpoints and modeled disposition" data-stopped={stopped} data-mode={pathMode}>
        <li><NetworkSymbol kind="endpoint" /><small>Source</small><strong>{result.src || 'Not reported'}</strong></li>
        <li><NetworkSymbol kind="physical" /><small>Ingress candidate</small><strong>{result.ingress && result.ingress !== '-' ? result.ingress : 'Not determined'}</strong></li>
        <li><NetworkSymbol kind={view.l2 ? 'link' : 'firewall'} /><small>{view.local ? 'Local-In' : view.l2 ? 'Layer 2 candidate' : 'Firewall evaluation'}</small><strong>{view.trafficType}</strong>{!view.local && !view.l2 && view.destination && <small>Egress candidate: {view.destination}</small>}</li>
        <li><NetworkSymbol kind="endpoint" /><small>{view.local ? 'Local target' : stopped ? 'Requested destination' : 'Destination candidate'}</small><strong>{result.dst || 'Not reported'}</strong>{result.translated_destination && <small>Translated: {result.translated_destination}</small>}<small>{pathStatus}</small></li>
      </ol>
      {view.verdict === 'INDETERMINATE' && result.policy_verdict && <p className="fw-sim-inline-notice">Configured policy candidate: {result.policy_verdict === 'ALLOW' ? 'Allow' : 'Deny'}. This is conditional on the modeled path and packet criteria; forwarding is unverified.</p>}
      <PropertyTable items={[
        { label: result.ingress_basis === 'vip_binding' ? 'VIP-bound ingress candidate' : 'Ingress interface', value: valueWithInspector(result.ingress, targets.ingress, 'interface') },
        { label: view.destinationLabel, value: valueWithInspector(view.destination, targets.destination, 'interface') },
        ...(result.ingress_candidates?.length ? [{ label: 'Reverse-route candidates', value: result.ingress_candidates.join(', '), wide: true }] : []),
        ...(result.translated_destination ? [{ label: 'Destination translation', value: `${result.dst} → ${result.translated_destination}`, wide: true }] : []),
        ...(result.sdwan_zones?.length ? [{ label: 'SD-WAN zones', value: result.sdwan_zones.join(', ') }] : []),
        ...(result.egress_candidates && result.egress_candidates.length > 1 ? [{ label: 'Configured egress candidates', value: result.egress_candidates.join(', '), wide: true }] : []),
        { label: 'NAT', value: result.nat ?? 'Not reported' },
        ...(result.source_nat_candidate ? [{ label: 'Configured source NAT address / range', value: result.source_nat_candidate, wide: true }] : []),
        ...(result.reverse_dnat ? [{ label: 'Expected reverse DNAT', value: `${result.reverse_dnat} (matching session)`, wide: true }] : []),
        ...(result.reverse_snat ? [{ label: 'Expected reverse SNAT', value: result.reverse_snat, wide: true }] : []),
        { label: 'Return path', value: result.return_path || (view.verdict === 'INDETERMINATE' && !steps.some(step => /return path/i.test(step.stage)) ? 'Not evaluated — trace incomplete' : stopped ? 'Not evaluated — forwarding not established' : 'Not reported'), wide: true },
      ]} />
      {!!result.vip_candidates?.length && !result.translated_destination && <section className="fw-sim-processing" aria-label="Potential VIP mappings"><h3 className="fw-sim-section-heading">Potential VIP mappings</h3>{result.vip_candidates.map((vip, index) => <p key={index}>{vip.name} · {vip.external_ip} → {vip.mapped_ips.join(', ') || 'Unresolved'} · {vip.interface}{vip.external_port ? ' · ' + vip.protocol + '/' + vip.external_port : ''}</p>)}</section>}
      {!!result.reverse_vips?.length && <section className="fw-sim-processing" aria-label="Public VIP mappings"><h3 className="fw-sim-section-heading">Public VIP mappings to this destination</h3><p>For inbound Internet traffic, use the external address as the pre-NAT destination and select its incoming interface.</p>{result.reverse_vips.map((vip, index) => <p key={index}>{vip.name} · {vip.external_ip} → {vip.mapped_ips.join(', ')} · {vip.interface}{vip.external_port ? ' · ' + vip.protocol + '/' + vip.external_port : ''}</p>)}</section>}
      {view.ingressUnresolved && !!result.ingress_candidates?.length && <p className="fw-sim-inline-notice">Select the actual incoming interface above and trace again. Reverse-route candidates are not verified live ingress interfaces.</p>}
      {!!result.warnings?.length && (
        <div className="fw-sim-inline-notice" role="status">
          <strong>Limitations ({result.warnings.length})</strong>
          <ul>{result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>
        </div>
      )}
      {steps.length > 0 && <section className="fw-sim-processing" aria-label="Processing details">
        <h3 className="fw-sim-section-heading">Processing details</h3>
        <ol className="fw-trace-stages" aria-label="Packet trace stages">
          {steps.map((step, index) => <li key={`${step.step}-${step.stage}-${index}`} data-tone={stepTone(step.tone)}>
            <span className="fw-trace-stage-number" aria-hidden="true">{step.step}</span>
            <details open={step.tone === 'danger' || step.tone === 'warn' || undefined}>
              <summary><strong>{step.stage}</strong><span className={`inventory-tone-${stepTone(step.tone)}`}>{step.outcome}</span></summary>
              <p>{step.details}</p>
            </details>
          </li>)}
        </ol>
      </section>}
      <p className="fw-route-evidence-note">Configuration-derived evaluation, not a live packet capture or verified forwarding path.</p>
      {inspector && <ReportDetails sourceEvidence={sourceEvidence} row={inspector.row} subsection={inspector.section} vendor={result.vendor} onClose={() => setInspector(null)} />}
    </div>
  )
}
