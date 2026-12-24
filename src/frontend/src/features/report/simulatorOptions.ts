import { asRows, type ReportRow } from './reportFormatting'

export type SimulatorSelectOptions = {
  interfaces: string[]
  zones: string[]
  vdoms: string[]
  scopes: string[]
  virtualRouters: string[]
}

function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set([...values].map((v) => v.trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b))
}

export function extractSimulatorOptions(sections: ReportRow): SimulatorSelectOptions {
  const ifaceRows = asRows(sections.interfaces)
  const zoneRows = asRows(sections.zones)
  const vrRows = [...asRows(sections.virtual_routers), ...asRows(sections.logical_routers)]
  const policyRows = [...asRows(sections.policies), ...asRows(sections.security_rules)]

  const interfaces = sortedUnique(
    ifaceRows
      .filter((r) => String(r.type ?? '').toLowerCase() !== 'zone')
      .map((r) => String(r.name ?? r.interface ?? '')),
  )

  const zones = sortedUnique([
    ...zoneRows.map((r) => String(r.name ?? r.zone ?? '')),
    ...ifaceRows.filter((r) => String(r.type ?? '').toLowerCase() === 'zone').map((r) => String(r.name ?? r.zone ?? '')),
  ])

  const vdoms = sortedUnique([
    ...ifaceRows.map((r) => String(r.vdom ?? '')),
    ...policyRows.map((r) => String(r.vdom ?? '')),
  ])

  const scopes = sortedUnique(
    policyRows
      .map((r) => String(r.vsys ?? r.device_group ?? r.scope_name ?? ''))
      .filter((v) => v && v !== '<unscoped>'),
  )

  const virtualRouters = sortedUnique(
    vrRows.map((r) => String(r.name ?? '')),
  )

  return { interfaces, zones, vdoms, scopes, virtualRouters }
}


export type TraceIngressOption = { name: string; disabled: boolean; reason?: string; verified: boolean }

/** Use backend configuration eligibility when available. Legacy previews
 * retain selectable unknowns, with final validation performed by the API. */
export function extractTraceIngressOptions(sections: ReportRow, vdom = ''): TraceIngressOption[] {
  const groups = new Map<string, { eligible: boolean; reason?: string; verified: boolean }[]>()
  for (const row of asRows(sections.interfaces)) {
    if (String(row.type ?? '').toLowerCase() === 'zone') continue
    if (vdom && vdom.toLowerCase() !== 'all' && String(row.vdom || 'root').toLowerCase() !== vdom.toLowerCase()) continue
    const name = String(row.name ?? row.interface ?? '')
    if (!name) continue
    const evidence = row.trace_ingress as { eligible?: boolean; reason?: string | null } | undefined
    const verified = typeof evidence?.eligible === 'boolean'
    const disabled = ['disable', 'disabled', 'down'].includes(String(row.status ?? '').toLowerCase())
    const eligible = verified ? evidence!.eligible === true : !disabled
    const reason = eligible ? undefined : evidence?.reason || 'Administratively disabled'
    const items = groups.get(name) ?? []
    items.push({ eligible, reason, verified })
    groups.set(name, items)
  }
  return [...groups].map(([name, items]) => {
    const eligible = items.filter(item => item.eligible)
    const reason = eligible.length > 1 ? 'Ambiguous interface — select a specific VDOM'
      : eligible.length === 0 ? [...new Set(items.map(item => item.reason || 'Unavailable'))].join('; ') : undefined
    return { name, disabled: eligible.length !== 1, reason, verified: items.every(item => item.verified) }
  }).sort((a, b) => a.name.localeCompare(b.name))
}
