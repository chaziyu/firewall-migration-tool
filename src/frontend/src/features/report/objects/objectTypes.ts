export type ObjectRow = Record<string, unknown>

export const ADDRESS_KIND_LABELS: Record<string, string> = {
  ip_host: 'IP Host',
  ip_subnet: 'IP Subnet',
  ip_range: 'IP Range',
  ip_wildcard: 'IP Wildcard',
  fqdn: 'FQDN',
  wildcard_fqdn: 'Wildcard FQDN',
  interface_subnet: 'Interface Subnet',
  dynamic: 'Dynamic',
  geography: 'Geography',
  mac: 'MAC',
  route_tag: 'Route Tag',
  special: 'Special',
  vendor_specific: 'Vendor Specific',
  unknown: 'Unknown',
}

export function addressKind(row: ObjectRow): string {
  const normalized = row.address_kind
  if (typeof normalized === 'string' && Object.hasOwn(ADDRESS_KIND_LABELS, normalized)) return normalized
  const raw = String(row.type ?? row.address_type ?? row.source_type ?? '').trim().toLowerCase()
  const value = String(row.normalized_value ?? row.value ?? row.fqdn ?? '').trim()
  if (/^(host|hosts|ip_host)$/.test(raw)) return 'ip_host'
  if (/^(network|networks|ipmask|ipprefix|subnet|ip_netmask|ip-netmask|netmask|cidr|ip|ip4|ip6|ip-prefix|ip_subnet)$/.test(raw)) {
    const parts = value.split(/\s+/)
    const [address, prefix] = parts[0].split('/')
    const ip = numericAddressKey(address)
    if (ip && (prefix === (ip.version === 4 ? '32' : '128') || (parts.length === 2 && parts[1] === '255.255.255.255') || (prefix === undefined && parts.length === 1 && !/^(network|networks|subnet|ip_subnet)$/.test(raw)))) return 'ip_host'
    return 'ip_subnet'
  }
  if (/^(iprange|ip_range|ip-range|range|ranges|address-range)$/.test(raw)) return 'ip_range'
  if (/^(fqdn|dns-domain|domain)$/.test(raw)) return /[*?[\]]/.test(value) ? 'wildcard_fqdn' : 'fqdn'
  if (/^(wildcard-fqdn|wildcard_fqdn|host-regex)$/.test(raw)) return 'wildcard_fqdn'
  if (/^(interface-subnet|interface_subnet)$/.test(raw)) return 'interface_subnet'
  if (/^(wildcard|ip-wildcard|ip_wildcard|wildcardmask)$/.test(raw)) return 'ip_wildcard'
  const semantic = raw.replace(/-/g, '_')
  return Object.hasOwn(ADDRESS_KIND_LABELS, semantic) ? semantic : 'unknown'
}

export function addressKindLabel(row: ObjectRow): string {
  return ADDRESS_KIND_LABELS[addressKind(row)]
}

export function numericAddressKey(value: unknown): { version: number; value: bigint } | null {
  if (typeof value !== 'string') return null
  const token = value.trim().split(/[\s/-]/, 1)[0]
  if (!token) return null
  const ipv4 = token.split('.')
  if (ipv4.length === 4 && ipv4.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)) {
    return { version: 4, value: ipv4.reduce((total, part) => (total << 8n) | BigInt(part), 0n) }
  }
  if (!token.includes(':')) return null
  const sections = token.split('::')
  if (sections.length > 2) return null
  const left = sections[0] ? sections[0].split(':') : []
  const right = sections[1] ? sections[1].split(':') : []
  const missing = 8 - left.length - right.length
  if ((sections.length === 1 && missing !== 0) || missing < 0) return null
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right]
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null
  return { version: 6, value: groups.reduce((total, group) => (total << 16n) | BigInt(`0x${group}`), 0n) }
}

const CATEGORY_KEYS: Record<string, string[]> = {
  'Network Objects': ['addresses', 'addresses_ipv6', 'address_groups', 'address6_templates', 'wildcard_fqdns', 'regions', 'firewall_regions', 'vendor_macs', 'network_objects', 'network_groups'],
  'Service Objects': ['services', 'service_groups', 'service_categories', 'protocol_port_objects'],
  'Application Objects': ['applications', 'custom_applications', 'application_groups', 'application_filters', 'custom_threats'],
  'Time & Traffic': ['schedules', 'schedule_groups', 'time_ranges', 'traffic_shapers', 'per_ip_shapers'],
  'External Resources': ['external_lists', 'external_resources'],
  'Advanced Objects': ['protocol_options', 'virtual_servers', 'ldb_monitors', 'custom_url_categories', 'data_patterns', 'tags', 'device_objects', 'hip_objects', 'hip_profiles', 'session_ttl_ports', 'session_helpers'],
}

export function objectCategory(key: string, vendor?: string): string {
  if (vendor === 'juniper_srx' && ['services', 'service_groups'].includes(key)) return 'Application Objects'
  return Object.entries(CATEGORY_KEYS).find(([, keys]) => keys.includes(key))?.[0] ?? 'Advanced Objects'
}

export function groupObjectTabs(keys: string[], vendor?: string): string[] {
  const groups = new Map<string, string[]>()
  let hasAnalysis = false
  for (const key of keys) {
    if (key === 'object_analysis') {
      hasAnalysis = true
      continue
    }
    const category = objectCategory(key, vendor)
    const group = groups.get(category)
    if (group) group.push(key)
    else groups.set(category, [key])
  }
  const ordered = Array.from(groups.values()).flat()
  return hasAnalysis ? [...ordered, 'object_analysis'] : ordered
}
