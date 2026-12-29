import type { ReportRow } from './reportFormatting'

export const settingsTabs = ['Settings', 'High Availability', 'Logging', 'SNMP', 'Session Timeouts'] as const
export type SettingsTab = typeof settingsTabs[number]

export const fmcSettingsCategory: Record<SettingsTab, string> = {
  Settings: 'General', 'Session Timeouts': 'General', 'High Availability': 'HA', Logging: 'Logging', SNMP: 'Monitoring',
}

export function fmcSettingsTabId(tab: SettingsTab): string {
  return `fmc_system_configuration:${tab}`
}
export type SettingsItem = {
  row: ReportRow
  key: string
  label: string
  kind: string
  entity: string | null
  fields: ReportRow
}

function record(value: unknown): ReportRow {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as ReportRow : {}
}

export function maskToPrefix(value: unknown): string {
  if (typeof value !== 'string') return settingValue(value)
  const trimmed = value.trim()
  if (/^\/\d{1,2}$/.test(trimmed)) return trimmed
  const parts = trimmed.split('.')
  if (parts.length !== 4 || !parts.every(part => /^\d{1,3}$/.test(part))) return trimmed
  const octets = parts.map(Number)
  if (octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) return trimmed
  const bits = octets.map(octet => octet.toString(2).padStart(8, '0')).join('')
  if (!/^1*0*$/.test(bits)) return trimmed
  const zeroIndex = bits.indexOf('0')
  return `/${zeroIndex < 0 ? 32 : zeroIndex}`
}

function sourcePlaneTag(plane: unknown): string {
  const value = String(plane ?? '')
  return value.includes('lina') ? 'LINA' : value.includes('vms') ? 'VMS' : value || 'Unverified'
}

export function settingsItems(rows: ReportRow[]): SettingsItem[] {
  const items = rows.map((row, index) => {
    const p = record(row.presentation)
    return { row, key: String(index), label: String(p.label ?? row.setting ?? 'Setting'),
      kind: String(p.kind ?? 'text'), entity: typeof p.entity === 'string' ? p.entity : null,
      fields: record(p.fields) }
  })
  // Link fields share an explicit source context and plane. Keep conflicting
  // observations separate instead of choosing a value.
  // Message overrides with matching message_id and identical suppression/severity
  // reconcile into one grouped observation retaining all source references.
  const result: SettingsItem[] = []
  const links = new Map<string, SettingsItem>()
  const ambiguousLinks = new Set<string>()
  const messages = new Map<string, SettingsItem>()
  const conflictingMessages = new Set<string>()
  for (const item of items) {
    if (item.entity === 'message_override' && item.fields.message_id != null) {
      const msgKey = String(item.fields.message_id)
      const refs = Array.isArray(item.row.source_refs) ? item.row.source_refs : []
      if (conflictingMessages.has(msgKey)) {
        result.push({ ...item, row: { ...item.row, agreement: 'Conflict' } })
        continue
      }
      const existing = messages.get(msgKey)
      if (!existing) {
        const copy = { ...item, fields: { ...item.fields }, row: { ...item.row, source_refs: [...refs],
          _planes: [sourcePlaneTag(item.row.source_plane)] } }
        messages.set(msgKey, copy)
        result.push(copy)
      } else {
        const suppressedConflict = existing.fields.suppressed != null && item.fields.suppressed != null
          && Boolean(existing.fields.suppressed) !== Boolean(item.fields.suppressed)
        const severityConflict = existing.fields.severity != null && item.fields.severity != null
          && String(existing.fields.severity) !== String(item.fields.severity)
        if (suppressedConflict || severityConflict) {
          conflictingMessages.add(msgKey)
          existing.row = { ...existing.row, agreement: 'Conflict' }
          result.push({ ...item, row: { ...item.row, agreement: 'Conflict' } })
        } else {
          const prevPlanes = Array.isArray(existing.row._planes) ? existing.row._planes as string[] : []
          const nextPlanes = [...new Set([...prevPlanes, sourcePlaneTag(item.row.source_plane)])]
          existing.fields = { ...existing.fields, ...Object.fromEntries(Object.entries(item.fields).filter(([, v]) => v != null)) }
          existing.row = {
            ...existing.row,
            _planes: nextPlanes,
            source_refs: [...(existing.row.source_refs as unknown[] ?? []), ...refs],
            agreement: nextPlanes.length > 1 ? 'Candidate match — applicability unverified' : 'Same-source match',
          }
        }
      }
      continue
    }
    if (item.entity !== 'failover_link') { result.push(item); continue }
    const refs = Array.isArray(item.row.source_refs) ? item.row.source_refs : []
    const context = record(refs[0]).source_context
    if (!context) { result.push(item); continue }
    const key = JSON.stringify([item.row.source_plane, context, item.fields.link])
    if (ambiguousLinks.has(key)) { result.push(item); continue }
    const existing = links.get(key)
    if (existing && Object.entries(item.fields).some(([k, v]) => existing.fields[k] != null && existing.fields[k] !== v)) {
      ambiguousLinks.add(key)
      result.push(item)
    } else if (!existing) {
      const copy = { ...item, fields: { ...item.fields }, row: { ...item.row } }
      links.set(key, copy)
      result.push(copy)
    } else {
      existing.fields = { ...existing.fields, ...item.fields }
      existing.row = { ...existing.row, source_refs: [...(existing.row.source_refs as unknown[] ?? []), ...refs] }
    }
  }
  return result
}

export function settingsTab(category: unknown): SettingsTab {
  return settingsTabs.slice(1).includes(category as Exclude<SettingsTab, 'Settings'>) ? category as SettingsTab : 'Settings'
}

export function settingValue(value: unknown, kind = 'text'): string {
  if (value == null || value === '') return 'Unverified'
  if (kind === 'reference') {
    if (Array.isArray(value)) return value.map(v => settingValue(v, kind)).join('\n') || 'Unverified'
    const ref = record(value)
    return String(ref.status).toLowerCase() === 'resolved' && typeof ref.name === 'string' ? ref.name : 'Unresolved reference'
  }
  if (typeof value === 'boolean') {
    if (kind === 'snort_engine') return value ? 'Snort 3' : 'Snort 3 disabled'
    return kind === 'enabled' ? value ? 'Enabled' : 'Disabled' : value ? 'Yes' : 'No'
  }
  if (Array.isArray(value)) return value.map(v => settingValue(v, kind)).join('\n') || 'Empty'
  if (typeof value === 'object') {
    const ref = record(value)
    if (typeof ref.observed_count === 'number') return `${ref.observed_count} observed · Details unverified`
    return Object.entries(value).map(([k, v]) => `${k}: ${settingValue(v)}`).join(' · ') || 'Unverified'
  }
  if (kind === 'enabled' && typeof value === 'string' && /^(true|false)$/i.test(value)) return value.toLowerCase() === 'true' ? 'Enabled' : 'Disabled'
  if (kind === 'role' || kind === 'mode' || kind === 'severity') return String(value).replace(/^./, s => s.toUpperCase())
  if (kind === 'duration' && /^\d{1,2}:\d\d:\d\d$/.test(String(value))) return String(value).padStart(8, '0')
  return String(value)
}

export const entityTables: Record<string, { title: string; columns: Array<[string, string]>; defaultHidden?: string[] }> = {
  failover_link: {
    title: 'Failover Links',
    columns: [['link', 'Link'], ['active_ip', 'Active IP'], ['standby_ip', 'Standby IP'], ['mask', 'Prefix']],
    defaultHidden: ['source'],
  },
  interface_monitor: {
    title: 'Interface Monitoring',
    columns: [['interface', 'Interface'], ['active_ip', 'Active IP'], ['standby_ip', 'Standby IP'], ['mask', 'Prefix'], ['monitored', 'Monitored'], ['active_ipv6', 'Active IPv6'], ['standby_ipv6', 'Standby IPv6'], ['asr_group', 'ASR group']],
    defaultHidden: ['active_ipv6', 'standby_ipv6', 'asr_group', 'source'],
  },
  syslog_destination: {
    title: 'Syslog Destinations',
    columns: [['host', 'Server'], ['port', 'Port'], ['severity', 'Severity'], ['facility', 'Facility'], ['enabled', 'Enabled'], ['interface', 'Interface'], ['transport', 'Protocol']],
    defaultHidden: ['interface', 'transport', 'source'],
  },
  access_logging: {
    title: 'Access Control Logging',
    columns: [['policy', 'Policy'], ['severity', 'Severity'], ['destination', 'Destination'], ['use_platform_syslog', 'Platform syslog'], ['syslogServer', 'Destination reference'], ['syslogServer_status', 'Reference status'], ['file_logging', 'File logging'], ['ips_logging', 'IPS logging']],
    defaultHidden: ['syslogServer', 'syslogServer_status', 'file_logging', 'ips_logging', 'source'],
  },
  message_override: {
    title: 'Message Overrides',
    columns: [['message_id', 'Message ID'], ['suppressed', 'Suppressed'], ['severity', 'Severity'], ['agreement', 'Reconciliation']],
    defaultHidden: ['severity', 'agreement', 'source'],
  },
  snmp_host: {
    title: 'SNMP Hosts',
    columns: [['host', 'Host'], ['interface', 'Interface'], ['version', 'Version'], ['udp_port', 'Port'], ['mode', 'Mode']],
    defaultHidden: ['udp_port', 'mode', 'source'],
  },
  snmp_station: {
    title: 'Management-station Evidence',
    columns: [['host', 'Host'], ['version', 'Version'], ['port', 'Port'], ['management_interface', 'Management interface'], ['interface_evidence', 'Interface evidence']],
    defaultHidden: ['source'],
  },
}
