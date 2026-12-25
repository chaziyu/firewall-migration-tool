import { hasReportedValue, type ReportRow } from '../reportFormatting.ts'

/** Presentation only. The complete vendor schema and row data remain available. */
const POLICY_SECTIONS = new Set(['policies', 'security_policies', 'security_rules', 'access_rules', 'access_control_policies'])
const POLICY_CORE: Record<string, string[]> = {
  fortigate: ['policy_id', 'rule_order', 'name', 'source_interfaces', 'source_addresses', 'destination_interfaces', 'destination_addresses', 'services', 'effective_action', 'action', 'nat', 'effective_status', 'status'],
  palo_alto: ['rule_order', 'name', 'from_zones', 'source_addresses', 'to_zones', 'destination_addresses', 'application', 'services', 'action', 'disabled'],
  juniper_srx: ['rule_order', 'name', 'source_zones', 'source_addresses', 'destination_zones', 'destination_addresses', 'applications', 'action', 'effective_state'],
  cisco_ftd: ['position', 'name', 'source_interfaces', 'source_addresses', 'destination_interfaces', 'destination_addresses', 'services', 'action', 'enabled'],
  cisco_asa: ['policy_id', 'name', 'interface', 'direction', 'source_addresses', 'destination_addresses', 'protocol', 'services', 'action', 'inactive'],
  checkpoint: ['policy_id', 'name', 'source_addresses', 'destination_addresses', 'services', 'action', 'enabled'],
}

const CONTEXT_FIELDS: Record<string, string[]> = {
  fortigate: ['vdom'],
  palo_alto: ['scope', 'rulebase', 'rulebase_type', 'rulebase_position', 'device_group'],
  juniper_srx: ['policy_scope', 'scope'],
  cisco_ftd: ['policy_name', 'device_name', 'domain_id', 'scope', 'section'],
  cisco_asa: ['scope', 'binding', 'acl_type'],
  checkpoint: ['scope', 'package', 'layer', 'section'],
}

// Only explicit universal selector tokens are ignored. Objects, opaque IDs,
// and unfamiliar tokens are conservatively considered meaningful.
function restricts(value: unknown, universal: readonly string[]): boolean {
  if (!hasReportedValue(value)) return false
  if (Array.isArray(value)) return value.some(item => restricts(item, universal))
  if (typeof value === 'string') return !universal.includes(value.trim().toLowerCase())
  return true
}
const ANY = ['', 'any', 'all']
const SCHEDULE_ANY = [...ANY, 'always', 'none']
function flag(value: unknown): boolean {
  if (!hasReportedValue(value)) return false
  if (typeof value === 'boolean') return value
  if (typeof value === 'number') return value !== 0
  if (typeof value === 'string') return !['false', 'no', '0', 'disable', 'disabled', 'off', 'none'].includes(value.trim().toLowerCase())
  return true
}
export function hasDistinctValues(rows: ReportRow[], key: string): boolean {
  let first: string | undefined
  for (let i = 0; i < rows.length; i += 1) {
    const raw = rows[i][key]
    const value = hasReportedValue(raw) ? JSON.stringify(raw) : ''
    if (first === undefined) first = value
    else if (value !== first) return true
  }
  return false
}
function needsFallback(rows: ReportRow[], preferred: string, fallback: string): boolean {
  return rows.some(row => !hasReportedValue(row[preferred]) && hasReportedValue(row[fallback]))
}

const COMMON_SELECTORS = ['source_user', 'source_users', 'users', 'user', 'groups', 'source_groups', 'source_ports', 'source_port', 'source_addresses_ipv6', 'destination_addresses_ipv6', 'hip_profiles', 'source_hip', 'destination_hip', 'category', 'url_categories', 'urls', 'content', 'source_dynamic_objects', 'destination_dynamic_objects', 'source_security_group_tags', 'destination_security_group_tags', 'vlan_tags', 'inline_application_filters', 'application_filters']
const NEGATION_FIELDS = ['source_negate', 'destination_negate', 'service_negate', 'source_address_negate', 'destination_address_negate', 'source_address_negate_ipv6', 'destination_address_negate_ipv6', 'srcaddr_negate', 'dstaddr_negate', 'backup_application_negate', 'negate_source', 'negate_destination']

export function isPolicySection(subsection: string): boolean {
  return POLICY_SECTIONS.has(subsection)
}

export function isPolicyDefaultSection(subsection: string, vendor: string): boolean {
  return POLICY_SECTIONS.has(subsection) && Object.hasOwn(POLICY_CORE, vendor)
}

export function policyColumnOrder(vendor: string): string[] {
  // Stable core identity first; all other fields remain selectable.
  return POLICY_CORE[vendor] ?? []
}

export function policyDefaultColumns(rows: ReportRow[], available: string[], vendor: string): string[] {
  const present = new Set(available)
  const has = (key: string) => present.has(key)
  const restricted = (key: string, universal: readonly string[] = ANY) => has(key) && rows.some(row => restricts(row[key], universal))
  const activeFlag = (key: string) => has(key) && rows.some(row => flag(row[key]))
  const context = (CONTEXT_FIELDS[vendor] ?? []).filter(key => has(key) && hasDistinctValues(rows, key) && !(vendor === 'fortigate' && key === 'vdom' && rows.every(row => !hasReportedValue(row.vdom) || String(row.vdom).trim().toLowerCase() === 'root')))
  const core = [...(POLICY_CORE[vendor] ?? [])]
  if (vendor === 'fortigate') {
    // ID identifies the native policy; configured sequence still controls default row ordering.
    if (has('policy_id') && rows.every(row => hasReportedValue(row.policy_id))) core.splice(core.indexOf('rule_order'), 1)
    for (const [preferred, fallback] of [['effective_action', 'action'], ['effective_status', 'status']]) {
      if (has(preferred) && !needsFallback(rows, preferred, fallback)) {
        core.splice(core.indexOf(fallback), 1)
      }
    }
    if (has('vdom') && rows.some(row => hasReportedValue(row.vdom) && String(row.vdom).trim().toLowerCase() !== 'root') && !context.includes('vdom')) context.push('vdom')
  }
  if (vendor === 'cisco_ftd' && !has('position')) core.unshift(has('collection_order') ? 'collection_order' : 'rule_id')
  if (vendor === 'cisco_asa' && has('binding') && rows.some(row => !hasReportedValue(row.interface) || !hasReportedValue(row.direction))) {
    if (!context.includes('binding')) context.push('binding')
  }
  if (vendor === 'checkpoint' && has('layer') && rows.some(row => flag(row.inline_depth) || hasReportedValue(row.inline_layer))) {
    if (!context.includes('layer')) context.push('layer')
  }
  if (vendor === 'checkpoint' && has('policy_id') && !rows.some(row => hasReportedValue(row.policy_id))) {
    core.splice(core.indexOf('policy_id'), 1)
  }
  // New policy rows may carry a compact selector summary. Keep the existing
  // individual restriction defaults only for older previews without it.
  const summarized = rows.length > 0 && rows.every(row => Object.hasOwn(row, 'match_conditions'))
  const matches = summarized ? [] : COMMON_SELECTORS.filter(key => restricted(key))
  const flags = summarized ? [] : NEGATION_FIELDS.filter(activeFlag)
  const extra: string[] = []
  if (!summarized) {
    for (const key of ['schedule', 'time', 'time_range']) if (restricted(key, SCHEDULE_ANY)) extra.push(key)
  }
  if (vendor === 'fortigate' && !summarized) {
    for (const [flagKey, names] of [
      ['internet_service', ['internet_service_name', 'internet_service_id', 'internet_service_custom', 'internet_service_group']],
      ['internet_service_src', ['internet_service_src_name', 'internet_service_src_id', 'internet_service_src_custom', 'internet_service_src_group']],
    ] as const) {
      if (activeFlag(flagKey)) {
        extra.push(flagKey)
        extra.push(...names.filter(key => restricted(key, [])))
      } else {
        // Preserve selector evidence when the associated mode is not reported.
        extra.push(...names.filter(key => restricted(key, []) && rows.some(row => !hasReportedValue(row[flagKey]) && hasReportedValue(row[key]))))
      }
    }
  }
  if (vendor === 'palo_alto') {
    if (!summarized && restricted('target')) extra.push('target')
    if (rows.some(row => ['pre', 'post'].includes(String(row.rulebase_position)) || hasReportedValue(row.device_group))) {
      for (const key of ['scope', 'rulebase_position']) if (has(key) && !context.includes(key) && rows.some(row => hasReportedValue(row[key]))) context.push(key)
    }
    if (context.includes('scope') && context.includes('device_group') && rows.every(row => !hasReportedValue(row.device_group) || hasReportedValue(row.scope))) context.splice(context.indexOf('device_group'), 1)
  }
  if (vendor === 'juniper_srx' && !summarized && restricted('dynamic_applications')) extra.push('dynamic_applications')
  if (vendor === 'cisco_ftd') {
    for (const key of (summarized ? ['unsupported_conditions'] : ['applications', 'unsupported_conditions'])) if (restricted(key, key === 'unsupported_conditions' ? [] : ANY)) extra.push(key)
    for (const key of ['acl_status']) if (has(key) && rows.some(row => hasReportedValue(row[key]))) extra.push(key)
  }
  if (vendor === 'checkpoint') {
    for (const key of (summarized ? ['inline_layer'] : ['vpn', 'install_on', 'inline_layer'])) {
      // An installation target can be meaningful even when named 'Policy Targets'.
      if (restricted(key, key === 'install_on' || key === 'inline_layer' ? [] : ANY)) extra.push(key)
    }
  }
  if (vendor === 'cisco_asa' && rows.some(row => hasReportedValue(row.source_sequence) || hasReportedValue(row.source_order))) {
    core.splice(0, 1, ...(rows.some(row => hasReportedValue(row.source_sequence)) ? ['source_sequence'] : []),
      ...(rows.some(row => !hasReportedValue(row.source_sequence) && hasReportedValue(row.source_order)) ? ['source_order'] : []))
  }
  if (vendor === 'checkpoint' && summarized) {
    if (restricted('backup_ordering', [])) extra.push('backup_ordering')
    if (has('track')) core.push('track')
  }
  // Context after rule identity. Restrictions before the decision.
  const identity = core.filter(key => ['rule_order', 'policy_id', 'position', 'collection_order', 'rule_id', 'name', 'source_sequence', 'source_order'].includes(key))
  const decision = core.filter(key => ['action', 'effective_action', 'nat', 'status', 'effective_status', 'enabled', 'disabled', 'inactive', 'effective_state'].includes(key))
  const match = core.filter(key => !identity.includes(key) && !decision.includes(key))
  const selected = [...new Set([...identity, ...context, ...match, ...matches, ...flags, ...extra, ...decision,
    ...(summarized && has('match_conditions') ? ['match_conditions'] : [])])].filter(has)
  return selected.length ? selected : available.slice(0, 1)
}
