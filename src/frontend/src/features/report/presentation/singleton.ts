import {
  asRecord,
  isMonoColumn,
  safeValue,
  sensitiveKey,
  type ReportRow,
} from '../reportFormatting.ts'
import { fieldLabel } from './columns.ts'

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
  if (value == null || value === '') return true
  if (Array.isArray(value)) return value.length === 0
  if (typeof value === 'object') return Object.keys(value).length === 0
  return false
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
  ]],
]

const SYSTEM_SETTINGS_GROUPS: Array<[string, string[]]> = [
  ['Device Identity', ['hostname', 'device', 'domain', 'timezone', 'name']],
  ['Management Network', ['type', 'ip_address', 'netmask', 'default_gateway', 'permitted_ip']],
  ['Updates & Services', ['update_server']],
  ['Login Banner', ['login_banner']],
]

const SINGLETON_METADATA_KEYS = new Set([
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
      label: fieldLabel(key),
      value,
      mono: isMonoColumn(key) || /^(timezone|admintimeout|admin_.*port|primary|secondary|server|source_ip|hostname|login_banner)$/i.test(key),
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

  if (subsection === 'system_global') {
    applyGroupedScalars(SYSTEM_GLOBAL_GROUPS, 'Logging & Management')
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
        fieldLabel(subsection) || 'Configuration',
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
      groups.push(withBooleanGroupFlag(fieldLabel(key), fields))
    }
  }
  for (const key of objectArrayKeys) {
    const items = (cleanSingletonValue(safe[key]) as unknown[])
      .filter(isPlainRecord)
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
      title: `${fieldLabel(key)} (${items.length})`,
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
