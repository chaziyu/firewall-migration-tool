import type { PacketTraceResponse } from '../../source/types'
import type { ReportRow } from '../reportFormatting'

export function packetTracePresentation(result: PacketTraceResponse) {
  const verdict = (result.verdict ?? '').trim().toUpperCase()
  const local = verdict === 'LOCAL-IN' || /\(Local-In\)\s*$/i.test(result.egress ?? '')
    || (result.steps ?? []).some(step => /^Local-In\b/i.test(step.stage))
  const destination = local ? (result.egress ?? '').replace(/\s*\(Local-In\)\s*$/i, '') : result.egress
  const noRoute = !local && /^(?:no route|not evaluated \(no route\))$/i.test(result.egress ?? '')
    || !local && /\bno route\b/i.test(result.policy ?? '')
  const l2 = verdict === 'L2 DIRECT'
  const ingressUnresolved = result.vendor === 'fortigate' && verdict === 'INDETERMINATE' && result.ingress === '-' && (result.steps ?? []).some(step => /ingress undetermined/i.test(step.outcome))
  const title = local
    ? verdict === 'DENY' || verdict === 'DROP' ? 'Local-In — denied by modeled configuration' : 'Local-In — access unverified'
    : noRoute ? 'No configured route found'
    : verdict === 'INDETERMINATE' && result.policy_verdict ? (result.policy_verdict === 'ALLOW' ? 'Policy allows — forwarding unverified' : 'Policy denies candidate path — forwarding unverified')
    : verdict === 'ALLOW' ? 'Allowed by modeled policy'
    : verdict === 'DENY' ? 'Denied by modeled policy'
    : verdict === 'DROP' ? 'Dropped in modeled trace'
    : l2 ? 'Layer 2 direct candidate' : ingressUnresolved ? 'Ingress interface undetermined' : 'Unable to determine'
  const tone = verdict === 'DENY' || verdict === 'DROP' ? 'deny'
    : verdict === 'ALLOW' && !local ? 'allow' : 'warn'
  return { verdict, local, l2, noRoute, ingressUnresolved, destination, title, tone,
    destinationLabel: local ? 'Local destination interface' : l2 ? 'Layer 2 destination interface' : 'Egress candidate',
    trafficType: local ? 'Local-In' : l2 ? 'Layer 2 direct' : noRoute ? 'Route unresolved' : 'Forwarding evaluation',
  }
}

export type TraceInspectorTarget = { section: string; row: ReportRow }
function rows(sections: ReportRow, key: string): ReportRow[] {
  const value = sections[key]
  return Array.isArray(value) ? value.filter((row): row is ReportRow => Boolean(row) && typeof row === 'object' && !Array.isArray(row)) : []
}
function uniqueTarget(sections: ReportRow, section: string, predicate: (row: ReportRow) => boolean): TraceInspectorTarget | undefined {
  const matches = rows(sections, section).filter(predicate)
  return matches.length === 1 ? { section, row: matches[0] } : undefined
}

/** Trace summaries are not stable object identifiers. Only offer an inspector
 * when the reported identity exactly matches one loaded configuration record.
 * Explicit VDOM selection may narrow matches; do not guess ambiguous scopes.
 */
export function packetTraceInspectorTargets(result: PacketTraceResponse, sections: ReportRow, vdom = '') {
  const view = packetTracePresentation(result)
  const inScope = (row: ReportRow) => !vdom || String(row.vdom ?? row.scope ?? '') === vdom
  const interfaceTarget = (name?: string) => name && name !== '-'
    ? uniqueTarget(sections, 'interfaces', row => inScope(row) && (row.name === name || row.display_name === name)) : undefined
  let policy: TraceInspectorTarget | undefined
  if (!view.local && result.vendor === 'fortigate') {
    const match = /^#(\d+) — (.+) \((?:accept|allow|deny|drop|ipsec)\)$/i.exec(result.policy ?? '')
    if (match) policy = uniqueTarget(sections, 'policies', row =>
      inScope(row) && String(row.policy_id ?? '') === match[1] && row.name === match[2])
  } else if (!view.local && result.vendor === 'palo_alto') {
    const match = /^(.+) \((?:allow|deny|drop|reset-client|reset-server|reset-both)\)$/i.exec(result.policy ?? '')
    if (match && (result.steps ?? []).some(step => step.stage === 'Security Policy' && step.outcome === result.policy)) {
      policy = uniqueTarget(sections, 'security_rules', row => row.name === match[1])
    }
  }
  if (result.policy_identity && !view.local) {
    const identity = result.policy_identity
    const section = result.vendor === 'fortigate' ? 'policies' : result.vendor === 'palo_alto' ? 'security_rules' : ''
    if (section) policy = uniqueTarget(sections, section, row => inScope(row) && row.name === identity.name &&
      (!identity.id || String(row.policy_id ?? '') === identity.id) &&
      (!identity.scope || [row.vdom, row.scope, row.scope_name, row.vsys, row.device_group].some(value => value === identity.scope)))
  }
  return { ingress: interfaceTarget(result.ingress_name || result.ingress), destination: interfaceTarget(result.egress_name || view.destination), policy }
}
