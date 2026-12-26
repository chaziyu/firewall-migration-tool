import {
  asRecord,
  hasReportedValue,
  hasInventoryContent,
  isMonoColumn,
  safeValue,
  sensitiveKey,
  type ReportRow,
} from '../reportFormatting.ts'
import { fieldLabel } from './columns.ts'
import { inventoryDisplayText } from '../reportFormatting.ts'

const FORTIOS_TIMEZONES: Record<string, string> = {
  '55': '(GMT+8:00) Beijing, Hong Kong, Urumqi',
  '56': '(GMT+8:00) Irkutsk, Ulaan Bataar',
  '57': '(GMT+8:00) Kuala Lumpur, Singapore',
  '58': '(GMT+8:00) Perth',
  '59': '(GMT+8:00) Taipei',
}

const SINGLETON_HIDDEN_KEYS = new Set([
  'Source section',
  'review',
  'explicit_fields',
  'unset_fields',
  'cli_vdom',
  'cli_scope',
])

function isEmptySingletonValue(value: unknown): boolean {
  return !hasReportedValue(value)
}

function cleanSingletonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(cleanSingletonValue)
  }
  if (value !== null && typeof value === 'object') {
    const raw = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(raw)) {
      if (SINGLETON_HIDDEN_KEYS.has(k) || sensitiveKey(k, v)) continue
      if (k === 'additional_settings' && isEmptySingletonValue(v)) continue
      if ((k === '@attributes' || k === '@Attributes') && isPlainRecord(v)) {
        const attrs = cleanSingletonValue(v) as Record<string, unknown>
        for (const [ak, av] of Object.entries(attrs)) {
          if (!(ak in out) && !isEmptySingletonValue(av)) {
            out[ak] = av
          }
        }
        continue
      }
      out[k] = cleanSingletonValue(v)
    }
    const keys = Object.keys(out)
    if (keys.length === 1 && keys[0].toLowerCase() === 'entry') {
      return out[keys[0]]
    }
    return out
  }
  return value
}

export function formatSingletonFieldValue(key: string, value: unknown, vendor = ''): string {
  const cleaned = cleanSingletonValue(safeValue(value, key))
  if (cleaned == null || cleaned === '') return '—'
  if (Array.isArray(cleaned)) {
    if (!cleaned.length) return '—'
    return cleaned
      .map((item) => {
        if (item !== null && typeof item === 'object') {
          const entries = Object.entries(item as Record<string, unknown>).filter(([, v]) => !isEmptySingletonValue(v))
          if (!entries.length) return '—'
          const parts = entries
            .map(([k, v]) => {
              const formatted = formatSingletonFieldValue(k, v, vendor)
              return formatted === '—' ? null : `${fieldLabel(k)}: ${formatted}`
            })
            .filter(Boolean)
          return parts.length ? parts.join(' · ') : '—'
        }
        return String(item)
      })
      .join(', ')
  }
  if (typeof cleaned === 'object') {
    const entries = Object.entries(cleaned as Record<string, unknown>).filter(([, v]) => !isEmptySingletonValue(v))
    if (!entries.length) return '—'
    const parts = entries
      .map(([k, v]) => {
        const formatted = formatSingletonFieldValue(k, v, vendor)
        return formatted === '—' ? null : `${fieldLabel(k)}: ${formatted}`
      })
      .filter(Boolean)
    return parts.length ? parts.join(' · ') : '—'
  }
  const normalizedKey = key.toLowerCase()
  const str = String(cleaned).trim()
  if (vendor === 'fortigate') {
    if (normalizedKey === 'timezone') {
      const code = str.replace(/^0+(?=\d)/, '')
      const label = FORTIOS_TIMEZONES[code]
      if (label) return `${str} — ${label}`
    }
    if ((normalizedKey === 'admintimeout' || normalizedKey === 'syncinterval') && /^\d+$/.test(str)) {
      return `${str} min`
    }
    if (normalizedKey === 'admin_lockout_duration' && /^\d+$/.test(str)) {
      return `${str} s`
    }
  }
  return str
}

const SYSTEM_GLOBAL_GROUPS: Array<[string, string[]]> = [
  ['Identity & Locale', ['hostname', 'alias', 'timezone', 'vdom_mode', 'language', 'gui_theme', 'vdom', 'scope']],
  ['Admin Access & Timeouts', [
    'admintimeout', 'admin_port', 'admin_sport', 'admin_ssh_port', 'admin_ssh_grace_time',
    'admin_lockout_threshold', 'admin_lockout_duration', 'admin_password_policy',
    'admin_https_ssl_versions', 'admin_telnet_port', 'strong_crypto', 'gui_https_redirect',
    'management_port_use_admin_sport', 'admin_https_redirect', 'admin_server_cert',
  ]],
]

const SYSTEM_SETTINGS_GROUPS: Array<[string, string[]]> = [
  ['Device Identity', ['hostname', 'device', 'domain', 'timezone', 'name']],
  ['Management Network', ['type', 'ip_address', 'netmask', 'default_gateway', 'permitted_ip']],
  ['Updates & Services', ['update_server']],
  ['Login Banner', ['login_banner']],
]

const SINGLETON_METADATA_KEYS = new Set([
  'object_id',
  'scope',
  'scope_name',
  'scope_type',
  'source_identity',
  'source_inventory_order',
  'source_path',
  'source_file',
  'source_line',
  'source_section',
])

const BOOLEAN_SINGLETON_VALUE = /^(yes|no|true|false|enable|disable|enabled|disabled|on|off)$/i

export type SingletonPropertyField = {
  key: string
  label: string
  value: string
  mono: boolean
  wide?: boolean
}

export type SingletonPropertyGroup = {
  title: string
  fields: SingletonPropertyField[]
  isBooleanGroup?: boolean
}

export type SingletonTableGroup = {
  key: string
  title: string
  columns: string[]
  rows: Array<Record<string, string>>
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isObjectArray(value: unknown): value is Array<Record<string, unknown>> {
  return Array.isArray(value) && value.length > 0 && value.some(isPlainRecord)
}

function withBooleanGroupFlag(title: string, fields: SingletonPropertyField[]): SingletonPropertyGroup {
  const isBooleanGroup =
    fields.length >= 2 && fields.every((field) => BOOLEAN_SINGLETON_VALUE.test(field.value.trim()))
  return isBooleanGroup ? { title, fields, isBooleanGroup: true } : { title, fields }
}

export function singletonPropertyGroups(
  row: ReportRow,
  subsection = '',
  vendor = '',
): {
  groups: SingletonPropertyGroup[]
  tables: SingletonTableGroup[]
  metadataFields: SingletonPropertyField[]
  emptyFields: string[]
} {
  const safe = asRecord(safeValue(row))
  const sslAliases: Record<string, string> = subsection === 'ssl_vpn_settings' ? {
    port: 'reported_listener_port', source_interface: 'reported_listener_interfaces',
    servercert: 'reported_certificate', default_portal: 'reported_default_portal',
  } : {}
  const allKeys = Object.keys(safe).filter(
    (key) => !SINGLETON_HIDDEN_KEYS.has(key) && !sensitiveKey(key, safe[key])
      && !(sslAliases[key] && sslAliases[key] in safe),
  )
  const emptyFields: string[] = []
  const scalarKeys: string[] = []
  const metadataKeys: string[] = []
  const nestedObjectKeys: string[] = []
  const objectArrayKeys: string[] = []

  for (const key of allKeys) {
    const val = cleanSingletonValue(safe[key])
    if (key === 'additional_settings' && isEmptySingletonValue(val)) {
      continue
    }
    if (isEmptySingletonValue(val)) {
      emptyFields.push(key)
    } else if (isPlainRecord(val)) {
      const nestedEntries = Object.entries(val).filter(([, nestedVal]) => !isEmptySingletonValue(nestedVal))
      if (nestedEntries.length === 0) emptyFields.push(key)
      else nestedObjectKeys.push(key)
    } else if (isObjectArray(val)) {
      objectArrayKeys.push(key)
    } else if (SINGLETON_METADATA_KEYS.has(key.toLowerCase().replace(/[\s-]+/g, '_'))) {
      metadataKeys.push(key)
    } else {
      scalarKeys.push(key)
    }
  }

  const toItem = (key: string, val: unknown = safe[key]): SingletonPropertyField => {
    const value = formatSingletonFieldValue(key, val, vendor)
    return {
      key,
      label: singletonFieldLabel(key, subsection),
      value,
      mono: isMonoColumn(key) || /^(admin_.*port|primary|secondary|server|source_ip|hostname|login_banner)$/i.test(key),
      wide: value.includes('\n') || value.length > 96,
    }
  }

  const metadataFields: SingletonPropertyField[] = metadataKeys.map((k) => toItem(k))

  const groups: SingletonPropertyGroup[] = []
  const tables: SingletonTableGroup[] = []
  const applyGroupedScalars = (groupDefs: Array<[string, string[]]>, fallbackTitle: string) => {
    const used = new Set<string>()
    const scalarSet = new Set(scalarKeys)
    const normalizedLookup = new Map<string, string>()
    for (const k of scalarKeys) {
      normalizedLookup.set(k.toLowerCase().replace(/[\s-]+/g, '_'), k)
    }
    for (const [title, keys] of groupDefs) {
      const matched = keys
        .map((k) => (scalarSet.has(k) ? k : normalizedLookup.get(k)))
        .filter((k): k is string => typeof k === 'string' && !used.has(k))
      matched.forEach((k) => used.add(k))
      if (matched.length) {
        groups.push(withBooleanGroupFlag(title, matched.map((k) => toItem(k))))
      }
    }
    const rest = scalarKeys.filter((k) => !used.has(k))
    if (rest.length) {
      groups.push(withBooleanGroupFlag(fallbackTitle, rest.map((k) => toItem(k))))
    }
  }

  if (vendor === 'fortigate' && subsection === 'ips_settings') {
    applyGroupedScalars([
      ['IPS settings', ['vdom', 'proxy_inline_ips', 'ha_session_pickup']],
      ['Packet logging', ['ips_packet_quota', 'packet_log_history', 'packet_log_memory', 'packet_log_post_attack']],
    ], 'Other IPS settings')
  } else if (vendor === 'fortigate' && subsection === 'ha_config') {
    const hbdev = safe.hbdev
    const tokens = typeof hbdev === 'string' ? hbdev.trim().split(/\s+/) : []
    if (tokens.length >= 2 && tokens.length % 2 === 0 && tokens.every((token, index) => index % 2 === 0 ? token.length > 0 : /^\d+$/.test(token))) {
      const index = scalarKeys.indexOf('hbdev')
      if (index >= 0) {
        scalarKeys.splice(index, 1)
        tables.push({ key: 'hbdev', title: 'Heartbeat interfaces', columns: ['interface', 'priority'], rows: tokens.filter((_, i) => i % 2 === 0).map((name, i) => ({ interface: name, priority: tokens[i * 2 + 1] })) })
      }
    }
    applyGroupedScalars([['High availability', ['mode', 'group_name', 'group_id', 'priority', 'override', 'session_pickup', 'password_configured', 'vdom']]], 'Other HA settings')
  } else if (vendor === 'fortigate' && subsection === 'system_password_policies') {
    applyGroupedScalars([
      ['Password policy', ['status', 'apply_to', 'minimum_length', 'reuse_password', 'min_change_characters', 'vdom']],
      ['Expiration', ['expire_status', 'expire_day']],
      ['Complexity', ['min_lower_case_letter', 'min_upper_case_letter', 'min_non_alphanumeric', 'min_number']],
    ], 'Other password settings')
  } else if (subsection === 'system_global') {
    applyGroupedScalars(SYSTEM_GLOBAL_GROUPS, 'Other global settings')
  } else if (subsection === 'system_settings') {
    applyGroupedScalars(SYSTEM_SETTINGS_GROUPS, 'Other System Settings')
  } else if (subsection === 'ssl_vpn_settings') {
    applyGroupedScalars([
      ['Configuration readiness', ['configuration_readiness', 'portal_count', 'authentication_rule_count', 'direct_ssl_policy_count', 'configuration_observations']],
      ['Connection settings', ['reported_listener_port', 'reported_listener_interfaces', 'reported_certificate', 'reported_default_portal', 'status']],
      ['Security settings', ['ssl_min_proto_ver', 'ssl_max_proto_ver', 'reqclientcert', 'banned_cipher', 'login_attempt_limit', 'login_timeout', 'login_block_time', 'auth_timeout', 'idle_timeout', 'documented_defaults']],
      ['Client network', ['tunnel_ip_pools', 'resolved_ip_pools', 'resolved_ipv6_pools', 'dns_server1', 'dns_server2', 'direct_ssl_policy_ids']],
    ], 'Other reported settings')
  } else if (scalarKeys.length) {
    groups.push(
      withBooleanGroupFlag(
        singletonFieldLabel(subsection) || 'Configuration',
        scalarKeys.map((k) => toItem(k)),
      ),
    )
  }

  for (const key of nestedObjectKeys) {
    const cleaned = cleanSingletonValue(safe[key]) as Record<string, unknown>
    const nonEmptyEntries = Object.entries(cleaned).filter(([, v]) => !isEmptySingletonValue(v))
    const fields: SingletonPropertyField[] = []
    for (const [k, v] of nonEmptyEntries) {
      const normSubKey = k.toLowerCase().replace(/[\s-]+/g, '_')
      if (normSubKey === 'device_telemetry' && isPlainRecord(v)) {
        const telemetryEntries = Object.entries(v).filter(([, tv]) => !isEmptySingletonValue(tv))
        if (telemetryEntries.length) {
          groups.push(withBooleanGroupFlag(fieldLabel(k), telemetryEntries.map(([tk, tv]) => toItem(tk, tv))))
          continue
        }
      }
      if (normSubKey === 'update_schedule' && isPlainRecord(v)) {
        const schedEntries = Object.entries(v).filter(([, sv]) => !isEmptySingletonValue(sv))
        if (schedEntries.length) {
          tables.push({
            key: `${key}.${k}`,
            title: fieldLabel(k),
            columns: ['component', 'configuration'],
            rows: schedEntries.map(([sk, sv]) => ({
              component: fieldLabel(sk),
              configuration: formatSingletonFieldValue(sk, sv, vendor),
            })),
          })
          continue
        }
      }
      if (isPlainRecord(v)) {
        const subEntries = Object.entries(v).filter(([, subVal]) => !isEmptySingletonValue(subVal))
        if (subEntries.length === 0) continue
        const allScalars = subEntries.every(([, subVal]) => !isPlainRecord(subVal) && !isObjectArray(subVal))
        if (allScalars) {
          for (const [subKey, subVal] of subEntries) {
            const item = toItem(subKey, subVal)
            fields.push({
              ...item,
              key: `${k}.${subKey}`,
              label: nonEmptyEntries.length === 1 ? item.label : `${fieldLabel(k)} · ${item.label}`,
            })
          }
          continue
        }
      }
      fields.push(toItem(k, v))
    }
    if (fields.length) {
      if (vendor === 'fortigate' && subsection === 'system_settings') {
        const gui = fields.filter(field => /^gui[_-]/i.test(field.key) && BOOLEAN_SINGLETON_VALUE.test(field.value.trim()))
        const rest = fields.filter(field => !gui.includes(field))
        if (gui.length) groups.push(withBooleanGroupFlag('GUI feature visibility', gui.map(field => ({ ...field, label: singletonFieldLabel(field.key.replace(/^gui[_-]/i, '')) }))))
        if (rest.length) groups.push(withBooleanGroupFlag(fieldLabel(key), rest))
      } else groups.push(withBooleanGroupFlag(fieldLabel(key), fields))
    }
  }
  for (const key of objectArrayKeys) {
    const items = (cleanSingletonValue(safe[key]) as unknown[])
      .filter(isPlainRecord).filter(hasInventoryContent)
    if (!items.length) continue
    const colOrder: string[] = []
    const colSeen = new Set<string>()
    for (const item of items) {
      for (const [col, val] of Object.entries(item)) {
        if (!colSeen.has(col) && !isEmptySingletonValue(val)) {
          colSeen.add(col)
          colOrder.push(col)
        }
      }
    }
    if (!colOrder.length) continue
    tables.push({
      key,
      title: `${singletonFieldLabel(key, subsection)} (${items.length})`,
      columns: colOrder,
      rows: items.map((item) => {
        const formatted: Record<string, string> = {}
        for (const col of colOrder) {
          formatted[col] = formatSingletonFieldValue(col, item[col], vendor)
        }
        return formatted
      }),
    })
  }

  return { groups, tables, metadataFields, emptyFields }
}

const SINGLETON_TAB_LABELS: Readonly<Record<string, string>> = {
  system_global: 'Global', system_dns: 'DNS', system_ntp: 'NTP',
  system_settings: 'Settings', ssh_settings: 'SSH', ha_config: 'HA', ha_configs: 'HA',
  system_password_policies: 'Password Policy', snmp_sysinfo: 'SNMP System',
  fortiguard: 'FortiGuard', log_settings: 'Settings', log_threat_weights: 'Threat Weights',
  log_memory_settings: 'Memory', log_disk_settings: 'Disk', juniper_chassis_cluster: 'Chassis Cluster',
  ssl_vpn_settings: 'SSL VPN Settings',
  ips_settings: 'IPS Settings', antivirus_settings: 'Antivirus Settings',
  router_settings: 'Router Settings', system_ike: 'IKE Settings',
}

// Classify the report's configuration blocks, not its current row count.
// Vendor exceptions are real per-server/destination inventories even with one row.
const SYSTEM_SETTINGS_SECTIONS = new Set([
  'system_global', 'system_dns', 'system_ntp', 'system_settings', 'device_setup_settings',
  'ssh_settings', 'system_password_policies', 'ha_config', 'ha_configs',
  'juniper_chassis_cluster', 'snmp_sysinfo', 'fortiguard', 'log_settings',
  'log_threat_weights', 'syslog_settings', 'fortianalyzer_settings',
  'log_fortiguard_settings', 'log_memory_settings', 'log_disk_settings', 'ssl_vpn_settings',
])
const FORTIGATE_SETTINGS_SECTIONS = new Set(['ips_settings', 'antivirus_settings', 'router_settings', 'system_ike'])

export function isScopedSettingsSection(section: string, vendor?: string): boolean {
  if (vendor === 'juniper_srx' && ['system_dns', 'system_ntp', 'syslog_settings'].includes(section)) return false
  if (vendor === 'checkpoint' && ['system_ntp', 'syslog_settings'].includes(section)) return false
  return SYSTEM_SETTINGS_SECTIONS.has(section) || (vendor === 'fortigate' && FORTIGATE_SETTINGS_SECTIONS.has(section))
}

/** Explicit configuration families, not arbitrary one-row inventories. */
export function singletonTabLabel(section: string, count: number): string | undefined {
  return count === 1 ? SINGLETON_TAB_LABELS[section] : undefined
}

const SINGLETON_FIELD_LABELS: Readonly<Record<string, string>> = {
  system_ntp: 'NTP Settings', ntpsync: 'NTP Synchronization',
  ntpservers: 'NTP Servers', ntpserver: 'NTP Servers', ntp_servers: 'NTP Servers',
  syncinterval: 'Synchronization interval',
  admintimeout: 'Admin idle timeout', admin_port: 'Admin HTTP port', admin_sport: 'Admin HTTPS port',
  admin_ssh_port: 'Admin SSH port', admin_telnet_port: 'Admin Telnet port',
  management_port_use_admin_sport: 'Management port uses admin HTTPS port',
  admin_https_redirect: 'HTTPS redirect', gui_https_redirect: 'GUI HTTPS redirect',
  admin_server_cert: 'Admin server certificate', admin_lockout_duration: 'Admin lockout duration',
  admin_lockout_threshold: 'Admin lockout threshold', gui_date_time_source: 'GUI date/time source',
  gui_auto_upgrade_setup_warning: 'GUI auto-upgrade setup warning', gui_device_latitude: 'GUI device latitude',
  gui_device_longitude: 'GUI device longitude', gui_ipv6: 'GUI IPv6', proxy_auth_timeout: 'Proxy authentication timeout',
  proxy_inline_ips: 'Proxy-mode inline IPS', ha_session_pickup: 'HA session pickup preference',
  ips_packet_quota: 'Packet log disk quota', packet_log_history: 'Packet log history',
  packet_log_memory: 'Packet log memory', packet_log_post_attack: 'Post-attack packet capture',
  sip_nat_trace: 'SIP NAT trace', h323_direct_model: 'H.323 direct model',
  hbdev: 'Heartbeat interfaces', password_configured: 'Password configured',
  expire_status: 'Password expiration', expire_day: 'Expiration period',
  expire_days: 'Expiration period', reuse_password: 'Password reuse',
  dns_database: 'DNS database', load_balance: 'Load balancing', dos_policy: 'DoS policy',
  explicit_proxy: 'Explicit proxy', dynamic_routing: 'Dynamic routing',
  policy_based_ipsec: 'Policy-based IPsec', ips: 'IPS', waf_profile: 'WAF profile',
  allow_unnamed_policy: 'Unnamed policy', multiple_interface_policy: 'Multiple interface policy',
}

export function singletonFieldLabel(key: string, subsection = '') {
  const normalized = key.toLowerCase().replace(/-/g, '_')
  if (subsection === 'system_ntp') {
    if (normalized === 'type') return 'Server Type'
    if (normalized === 'server') return 'Server Address'
    if (normalized === 'key_configured') return 'Authentication Key'
  }
  return SINGLETON_FIELD_LABELS[normalized] ?? fieldLabel(key)
}

export function singletonDisplayValue(field: SingletonPropertyField, subsection: string, booleanGroup = false) {
  const key = field.key.toLowerCase().replace(/-/g, '_')
  const raw = field.value.trim()
  const normalized = raw.toLowerCase()
  const positive = /^(yes|true|enable|enabled|on)$/.test(normalized)
  const negative = /^(no|false|disable|disabled|off)$/.test(normalized)
  let label = field.label
  let value = inventoryDisplayText(key, raw, subsection, raw)
  if (raw === '[REDACTED]') value = 'Redacted'
  else if (key.endsWith('_configured') && (positive || negative)) value = positive ? 'Configured' : 'Not configured'
  else if (subsection === 'system_ntp' && key === 'ntpsync' && (positive || negative)) value = positive ? 'Enabled' : 'Disabled'
  else if (subsection === 'system_ntp' && key === 'type' && normalized === 'custom') value = 'Custom'
  else if (subsection === 'system_ntp' && key === 'type' && normalized === 'fortiguard') value = 'FortiGuard'
  else if (subsection === 'ips_settings' && /^(ips_packet_quota|packet_log_history|packet_log_memory|packet_log_post_attack)$/.test(key) && /^\d+$/.test(raw)) {
    const unit = key === 'ips_packet_quota' ? 'MB' : key === 'packet_log_memory' ? 'kB' : raw === '1' ? 'packet' : 'packets'
    value = raw + ' ' + unit
  } else if (key === 'expire_day' || key === 'expire_days') {
    if (/^\d+$/.test(raw)) value = raw + (raw === '1' ? ' day' : ' days')
  } else if (booleanGroup && /^disable_/.test(key) && (positive || negative)) {
    label = field.label.replace(/^disable[\s-]+/i, '')
    value = positive ? 'Disabled' : 'Enabled'
  } else if (/^(enable|enabled|disable|disabled)$/.test(normalized) && (booleanGroup || /^(gui_|proxy_inline_ips$|admin_https_redirect$|management_port_use_admin_sport$|sip_nat_trace$|h323_direct_model$|override$|session_pickup$|expire_status$|reuse_password$|status$)/.test(key))) {
    value = positive ? 'Enabled' : 'Disabled'
  }
  if (subsection === 'system_password_policies' && key === 'status') label = 'Policy status'
  return { label, value }
}
