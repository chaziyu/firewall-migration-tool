import {
  asRecord,
  asRows,
  interfaceAddressDisplay,
  type ReportRow,
} from '../reportFormatting.ts'

export type SystemOverviewItem = {
  label: string
  value: string | null
  detail?: string | null
  missing?: 'Not reported' | 'Not assessed' | 'Not applicable' | 'Unverified'
}

export type HeroBadgeItem = {
  id?: string
  text: string
  variant: 'allow' | 'warn' | 'deny' | 'info' | 'muted'
  targetSection?: 'Security Audit'
}

export type HaOverviewInfo = {
  enabled: boolean
  title: string
  subtitle: string
  badgeText: string
  badgeVariant: 'allow' | 'info' | 'muted'
  items: SystemOverviewItem[]
}

export type ApplianceHeroInfo = {
  eyebrow: string
  title: string
  subtitle: string
  badges: HeroBadgeItem[]
}

function nonEmptyText(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  return trimmed || null
}

// Distinct values across multiple source records are not silently attributed to one device.
function unambiguousText(values: unknown[]): string | null {
  const unique = [...new Set(values.map(nonEmptyText).filter((v): v is string => v !== null))]
  return unique.length === 1 ? unique[0] : null
}

function textValues(value: unknown): string[] {
  return (Array.isArray(value) ? value.flatMap(textValues) : [nonEmptyText(value)].filter((v): v is string => v !== null))
}

function joinedValues(values: unknown[]): string | null {
  return [...new Set(values.flatMap(textValues).filter(v => !isUnsetAddress(v)))].join(', ') || null
}

function firstText(...candidates: unknown[]): string | null {
  for (const candidate of candidates) {
    const text = nonEmptyText(candidate)
    if (text) return text
  }
  return null
}

function isUnsetAddress(value: string): boolean {
  return value === '0.0.0.0' || value === '0.0.0.0 0.0.0.0' || value === '0.0.0.0/0'
}

function formatIpMask(raw: unknown): string | null {
  if (Array.isArray(raw)) {
    return [...new Set(raw.map(formatIpMask).filter((v): v is string => v !== null))].join(', ') || null
  }
  const text = nonEmptyText(raw)
  if (!text || isUnsetAddress(text)) return null
  // Preserve IPv6 addresses rather than extracting an embedded IPv4 substring.
  if (text.includes(':') && !text.includes(' ')) return text
  const matches = [...text.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})(?:\s+(\d{1,3}(?:\.\d{1,3}){3})|(\/\d{1,2}))?\b/g)]
  if (matches.length) {
    const cleaned: string[] = []
    for (const match of matches) {
      const [, addr, mask, cidr] = match
      const formatted = mask ? `${addr}/${mask}` : cidr ? `${addr}${cidr}` : addr
      if (!isUnsetAddress(formatted) && !cleaned.includes(formatted)) {
        cleaned.push(formatted)
      }
    }
    if (cleaned.length) return cleaned.join(', ')
    return null
  }
  if (/^\S+\s+\S+$/.test(text)) return text.replace(/\s+/, '/')
  return text
}

function isInactiveInterface(row: ReportRow): boolean {
  const status = String(row.status ?? '').trim().toLowerCase()
  return row.status === false || status === 'down' || status === 'disable' || status === 'disabled' || status === 'inactive' || status === 'shutdown'
}

function extractSystemWan(sections: ReportRow, ftd = false): SystemOverviewItem {
  const interfaces = asRows(sections.interfaces)
  const candidates = interfaces.length ? interfaces : asRows(sections.interface_topology)
  const byRole = candidates.filter((row) => String(row.role ?? '').trim().toLowerCase() === 'wan')
  const wanRows = byRole.length ? byRole : candidates.filter((row) => {
    const name = String(row.display_name ?? row.name ?? '').trim().toLowerCase()
    const zones = Array.isArray(row.zone) ? row.zone.map((item) => String(item).trim().toLowerCase()) : []
    if (ftd) {
      const labels = [name, row.nameif, row.display_name, ...zones].map(value => String(value ?? '').toLowerCase())
      return row.mode !== 'management' && !isInactiveInterface(row) && labels.some(label => /(?:^|[^a-z0-9])(?:wan\d*|outside|internet|untrust)(?:$|[^a-z0-9])/.test(label))
    }
    return /^wan\d*$/.test(name) || name === 'outside' || zones.some((z) => z === 'wan' || z === 'untrust' || z === 'outside')
  })
  const interfaceIp = (row: ReportRow) => formatIpMask(ftd && Array.isArray(row.ip) ? row.ip.filter(value => typeof value === 'string' && !value.startsWith('standby:')) : row.ip)
  const defaultInterfaces = new Set(ftd ? asRows(sections.routes).filter(row => ['0.0.0.0/0', '::/0'].includes(String(row.destination)) && row.tunneled !== true && !isInactiveInterface(row)).map(row => String(row.interface ?? '').toLowerCase()).filter(Boolean) : [])
  const viaDefault = ftd ? candidates.filter(row => row.mode !== 'management' && !isInactiveInterface(row) && [row.nameif, row.name, row.display_name].some(value => defaultInterfaces.has(String(value ?? '').toLowerCase()))) : []
  const defaultOnly = ftd && !wanRows.some(row => interfaceIp(row)) && viaDefault.length > 0
  const withIp = (defaultOnly ? viaDefault : wanRows)
    .map((row) => ({ name: nonEmptyText(ftd ? row.nameif ?? row.display_name ?? row.name : row.name ?? row.display_name), ip: interfaceIp(row), inactive: isInactiveInterface(row) }))
    .filter((item): item is { name: string | null; ip: string; inactive: boolean } => item.ip !== null)
    .sort((a, b) => Number(a.inactive) - Number(b.inactive))

  if (withIp.length) {
    const primaryLabel = withIp[0].name ? `${withIp[0].name}: ${withIp[0].ip}` : withIp[0].ip
    const extraDetail = withIp.length > 1 ? withIp.map(item => item.name ? `${item.name}: ${item.ip}` : item.ip).join('; ') : null
    return {
      label: defaultOnly ? 'Default-route Interface IP' : 'WAN IP / Netmask',
      value: withIp.map(item => item.ip).join(', '),
      detail: extraDetail ?? (withIp[0].name && primaryLabel !== withIp[0].ip ? `Interface: ${withIp[0].name}` : null),
    }
  }

  return { label: 'WAN IP / Netmask', value: null }
}

function extractSystemDns(data: ReportRow, sections: ReportRow): SystemOverviewItem {
  if (data.vendor === 'juniper_srx') {
    const servers = asRows(sections.system_dns)
    return { label: 'DNS Servers', value: joinedValues(servers.map(row => row.name)),
      detail: servers.some(row => row.routing_instance) ? servers.map(row => [row.name, row.routing_instance].filter(Boolean).join(' · ')).join('; ') : null }
  }
  if (data.vendor === 'checkpoint') {
    const rows = asRows(sections.system_dns)
    return { label: 'DNS Servers', value: rows.length === 1 ? joinedValues([rows[0].resolvers ?? [rows[0].primary, rows[0].secondary]]) : null,
      detail: rows.length > 1 ? 'Multiple Gaia system records; inspect source scope.' : null }
  }
  const dnsRows = [
    ...asRows(sections.system_dns).map(row => ({ primary: joinedValues([row.primary]), secondary: joinedValues([row.secondary]) })),
    ...asRows(sections.system_settings).map(row => {
      const dns = asRecord(row.dns_setting)
      const servers = asRecord(dns.servers)
      return { primary: joinedValues([servers.primary ?? dns.primary]), secondary: joinedValues([servers.secondary ?? dns.secondary]) }
    }),
  ].filter(row => row.primary || row.secondary)
  const pairs = [...new Map(dnsRows.map(row => [JSON.stringify(row), row])).values()]
  if (pairs.length > 1) return { label: 'Primary DNS', value: null, detail: 'Conflicting DNS settings across source records; inspect source scope.' }
  if (pairs.length === 1) {
    const { primary, secondary } = pairs[0]
    return { label: 'Primary DNS', value: primary, detail: secondary ? `Secondary: ${secondary}` : null }
  }
  if (data.vendor === 'cisco_ftd') {
    const groups = asRecord(asRecord(data.source_metadata).lina_dns_groups)
    const entries = Object.entries(groups).filter(([, value]) => Array.isArray(value) && value.length)
    const primaryGroup = entries.find(([group]) => group.toLowerCase() === 'defaultdns') ?? entries.find(([group]) => group === '')
    if (primaryGroup) {
      const servers = (primaryGroup[1] as unknown[]).filter((value): value is string => typeof value === 'string')
      return { label: 'Primary DNS', value: servers[0] ?? null,
        detail: servers.length > 1 ? 'Secondary: ' + servers.slice(1).join(', ') : null }
    }
    if (entries.length) return { label: 'DNS Server Groups', value: entries.map(([group, servers]) => group + ': ' + (servers as unknown[]).join(', ')).join('; ') }
  }
  if (data.vendor === 'cisco_asa') {
    const source = asRecord(data.source)
    const management = asRecord(source.management)
    const legacy = asRecord(management.dns)
    const settings = asRows(management.dns_settings ?? asRecord(source.other_source).dns_settings)
    const dnsSettings = settings.length ? settings : [legacy]
    const groups = asRows(management.dns)
    const evidence = dnsSettings.map(row => {
      const direct = textValues(row.name_servers).filter(value => !isUnsetAddress(value))
      if (direct.length) return { primary: direct[0], secondary: direct.slice(1).join(', ') || null }
      const groupName = firstText(row.default_server_group)
      const matches = groups.filter(group => groupName && group.name === groupName &&
        (group.source_context ?? group.context ?? null) === (row.source_context ?? row.context ?? null))
      const servers = matches.length === 1 ? textValues(matches[0].name_servers).filter(value => !isUnsetAddress(value)) : []
      return { primary: servers[0] ?? firstText(row.primary), secondary: servers.slice(1).join(', ') || firstText(row.secondary) }
    }).filter(row => row.primary || row.secondary)
    const distinct = [...new Map(evidence.map(row => [JSON.stringify(row), row])).values()]
    if (distinct.length > 1) return { label: 'Primary DNS', value: null, detail: 'Multiple ASA DNS contexts; inspect source scope.' }
    if (distinct.length === 1) return { label: 'Primary DNS', value: distinct[0].primary, detail: distinct[0].secondary ? 'Secondary: ' + distinct[0].secondary : null }
    if (groups.length) return { label: 'DNS Server Groups', value: groups.map(group => [group.name, joinedValues([group.name_servers])].filter(Boolean).join(': ')).join('; ') }
  }
  return { label: 'Primary DNS', value: null }
}

export function isLifecycleCardData(value: unknown): value is import('../../source/types').LifecycleCardData {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const candidate = value as Partial<import('../../source/types').LifecycleCardData>
  return (
    typeof candidate.id === 'string'
    && typeof candidate.title === 'string'
    && typeof candidate.subtitle === 'string'
    && typeof candidate.badge === 'object'
    && candidate.badge !== null
    && typeof candidate.badge.text === 'string'
    && typeof candidate.badge.variant === 'string'
    && Array.isArray(candidate.rows)
  )
}

function systemOverviewFields(data: ReportRow) {
  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const rootMeta = asRecord(data.source_metadata)
  const ftd = data.vendor === 'cisco_ftd'
  const sourcePlane = firstText(data.source_plane, rootMeta.source_plane)
  const managedFtd = ftd && (sourcePlane === 'fmc-backup' || sourcePlane === 'fmc-rest-bundle')
  const identity = ftd ? asRecord(rootMeta.device_identity_evidence) : {}
  const source = asRecord(data.source)
  const asaSystem = asRecord(asRecord(source.management).system)
  const systemGlobal = asRows(sections.system_global)
  const systemSettings = asRows(sections.system_settings)
  const scopes = Array.isArray(data.scopes) ? data.scopes.map((item) => asRecord(item)) : []

  const hostname = firstText(
    data.hostname,
    summary.hostname,
    summaryMeta.hostname,
    rootMeta.hostname,
    rootMeta.device_name,
    unambiguousText(systemGlobal.map(row => row.hostname)),
    unambiguousText(systemSettings.map(row => row.hostname)),
    source.hostname,
    asaSystem.hostname,
  )

  const serialNumber = managedFtd ? firstText(identity.serial_number) : firstText(
    identity.serial_number,
    data.serial_number,
    summary.serial_number,
    summaryMeta.serial_number,
    rootMeta.serial_number,
    rootMeta.serial,
    unambiguousText(systemSettings.map(row => row.device_serial)),
    unambiguousText(scopes.map(row => row.device_serial)),
  )

  const firmwareVersion = data.vendor === 'checkpoint' ? null : managedFtd
    ? firstText(identity.firmware)
    : firstText(
    identity.firmware,
    summaryMeta.fortios_version,
    data.source_version,
    summary.source_version,
    source.version,
    rootMeta.version,
    asaSystem.version,
  )

  return {
    hostname: { label: 'Hostname', value: hostname },
    wan: extractSystemWan(sections, ftd),
    dns: extractSystemDns(data, sections),
    serial: { label: 'Serial Number', value: serialNumber },
    firmware: { label: 'Firmware Version', value: firmwareVersion },
  }
}

export function systemOverviewItems(data: ReportRow): SystemOverviewItem[] {
  return Object.values(systemOverviewFields(data))
}

// Project existing per-vendor evidence only; do not infer runtime state.
function ntpOverview(data: ReportRow, sections: ReportRow): SystemOverviewItem {
  const source = asRecord(data.source)
  const rows = asRows(sections.system_ntp)
  const asa = asRows(asRecord(source.management).ntp).filter(row => row.negated !== true)
  if (data.vendor === 'checkpoint' && asRows(sections.system_global).length > 1) {
    return { label: 'NTP Servers', value: null, detail: 'Multiple Gaia system records; inspect source scope.' }
  }
  const pan = asRecord(asRows(sections.system_settings).length === 1 ? asRows(sections.system_settings)[0].ntp_servers : null)
  const panServers = ['primary-ntp-server', 'secondary-ntp-server', 'primary_ntp_server', 'secondary_ntp_server'].map(key => {
    const row = asRecord(pan[key])
    return row['ntp-server-address'] ?? row.ntp_server_address
  })
  const servers = joinedValues([
    ...rows.map(row => row.server ?? (data.vendor === 'juniper_srx' ? row.name : null)),
    ...rows.flatMap(row => [row.ntpservers, row.ntpserver, row.ntp_servers].flatMap(list => asRows(list).map(server => server.server))),
    ...asa.map(row => row.server), ...panServers,
  ])
  if (data.vendor === 'fortigate' && rows.length === 1) {
    const row = rows[0]
    const mode = nonEmptyText(row.type)?.toLowerCase()
    const sync = nonEmptyText(row.ntpsync)?.toLowerCase()
    const detail = sync === 'enable' ? 'Synchronization enabled' : sync === 'disable' ? 'Synchronization disabled' : null
    // Explicit FortiGuard mode identifies the configured provider, not live servers.
    // A custom server list can remain in the backup even when that mode is selected.
    if (mode === 'fortiguard') return { label: 'NTP Servers', value: 'FortiGuard', detail: [detail, servers && 'Stored custom servers: ' + servers].filter(Boolean).join(' · ') || null }
    return { label: 'NTP Servers', value: servers, detail }
  }
  return { label: 'NTP Servers', value: servers }
}

function configuredManagementIp(data: ReportRow, sections: ReportRow): SystemOverviewItem {
  const vendor = String(data.vendor)
  const interfaces = asRows(sections.interfaces)
  const globals = asRows(sections.system_global)
  const settings = asRows(sections.system_settings)
  if (vendor === 'cisco_ftd') {
    const identity = asRecord(asRecord(data.source_metadata).device_identity_evidence)
    return { label: 'Management IP', value: firstText(identity.management_ip), detail: identity.management_ip ? 'Archived device identity candidate; deployment unverified' : null }
  }
  if (vendor === 'palo_alto') {
    const row = settings.length === 1 ? settings[0] : {}
    const ip = firstText(row.ip_address)
    const mask = firstText(row.netmask)
    return { label: 'Management IP', value: ip, detail: mask ? 'Netmask: ' + mask : settings.length > 1 ? 'Multiple device settings; no single device selected' : null }
  }
  if (vendor === 'fortigate') return extractFortiGateMgmtIp(sections)
  const candidates = (interfaces.length ? interfaces : asRows(sections.interface_topology)).filter(row => {
    if (isInactiveInterface(row)) return false
    if (vendor === 'juniper_srx') return /^(fxp0|em0|me0)(?:\.\d+)?$/.test(String(row.name ?? ''))
    if (vendor === 'cisco_asa') return row.management_only === true
    if (vendor === 'checkpoint' && globals.length === 1) {
      return row.gaia_source_present === true && row.name === globals[0].management_interface
    }
    return false
  })
  const addresses = candidates.map(row => formatIpMask(row.ip))
  return { label: 'Management IP', value: candidates.length === 1 ? addresses[0] : null,
    detail: candidates.length === 1 ? 'Interface: ' + String(candidates[0].name) : candidates.length > 1 ? 'Multiple management interface records; inspect device scope' : null }
}

function extractFortiGateMgmtIp(sections: ReportRow): SystemOverviewItem {
  const interfaces = asRows(sections.interfaces)
  const activeInterfaces = interfaces.filter((row) => !isInactiveInterface(row))

  // 1. HA dedicated management reservation
  const haRows = asRows(sections.ha_config)
  const ha = haRows.length === 1 ? haRows[0] : undefined
  if (ha && String(ha.ha_mgmt_status ?? '').trim().toLowerCase() === 'enable' && Array.isArray(ha.ha_mgmt_interfaces)) {
    const haIfNames = new Set(
      ha.ha_mgmt_interfaces
        .map((entry) => nonEmptyText(asRecord(entry).interface))
        .filter((name): name is string => Boolean(name)),
    )
    const haIps: string[] = []
    const matchedNames: string[] = []
    for (const row of activeInterfaces) {
      const name = nonEmptyText(row.name)
      const ip = formatIpMask(row.ip)
      if (name && haIfNames.has(name) && ip) {
        haIps.push(ip)
        matchedNames.push(name)
      }
    }
    if (haIps.length) {
      return {
        label: 'Management IP',
        value: haIps.join(', '),
        detail: `HA Mgmt (${matchedNames.join(', ')})`,
      }
    }
  }

  // 2. Interface explicitly marked `set dedicated-to management`
  for (const row of activeInterfaces) {
    if (String(row.dedicated_to ?? '').trim().toLowerCase() === 'management') {
      const ip = formatIpMask(row.ip)
      if (ip) {
        return {
          label: 'Management IP',
          value: ip,
          detail: nonEmptyText(row.name) ? `Dedicated (${row.name})` : null,
        }
      }
    }
  }

  // 3. Interface with role=mgmt or name=mgmt*
  const mgmtRows = interfaces.filter((row) => {
    const role = String(row.role ?? '').trim().toLowerCase()
    const name = String(row.name ?? '').trim().toLowerCase()
    return role === 'mgmt' || name === 'mgmt' || name.startsWith('mgmt')
  })
  const orderedMgmt = [...mgmtRows.filter((row) => !isInactiveInterface(row)), ...mgmtRows.filter((row) => isInactiveInterface(row))]
  for (const row of orderedMgmt) {
    const ip = formatIpMask(row.ip)
    if (ip) {
      return {
        label: 'Management IP',
        value: ip,
        detail: nonEmptyText(row.name) ? `Interface: ${row.name}` : null,
      }
    }
  }

  // 4. system.global management_ip fallback
  const globals = asRows(sections.system_global)
  const sysGlobal = globals.length === 1 ? globals[0] : undefined
  if (sysGlobal && nonEmptyText(sysGlobal.management_ip)) {
    return { label: 'Management IP', value: nonEmptyText(sysGlobal.management_ip) }
  }
  return { label: 'Management IP', value: null }
}

function firstStringFromRecord(rec: ReportRow, ...keys: string[]): string | null {
  for (const key of keys) {
    const val = rec[key]
    if (typeof val === 'string' && val.trim()) return val.trim()
    if (typeof val === 'number') return String(val)
  }
  return null
}

export function haOverviewInfo(data: ReportRow): HaOverviewInfo | null {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const sections = asRecord(data.sections)

  const scopedHa = (rows: ReportRow[]): HaOverviewInfo | null => rows.length > 1 ? {
    enabled: false, title: 'Multiple HA records', subtitle: 'No single device scope selected', badgeText: 'Unverified', badgeVariant: 'muted',
    items: [{ label: 'Configured HA records', value: String(rows.length) }, { label: 'Runtime Status', value: 'Unverified' }],
  } : null
  if (vendor === 'fortigate') {
    const rows = asRows(sections.ha_config)
    const multiple = scopedHa(rows)
    if (multiple) return multiple
    const ha = rows[0]
    const mode = ha ? firstStringFromRecord(ha, 'mode') : null
    const enabled = Boolean(ha && mode && ['a-p', 'a-a', 'active-passive', 'active-active'].includes(mode.toLowerCase()))
    if (!enabled || !ha) {
      return {
        enabled: false,
        title: mode?.toLowerCase() === 'standalone' ? 'Standalone' : 'Not reported',
        subtitle: mode?.toLowerCase() === 'standalone' ? 'High Availability is disabled in the configuration.' : 'HA mode is not confirmed by the available configuration.',
        badgeText: mode?.toLowerCase() === 'standalone' ? 'Not Enabled' : 'Unknown',
        badgeVariant: 'muted',
        items: [{ label: 'Mode', value: mode?.toLowerCase() === 'standalone' ? 'Standalone' : null }],
      }
    }
    const groupName = firstStringFromRecord(ha, 'group_name')
    const hb = firstStringFromRecord(ha, 'hbdev')
    return {
      enabled: true,
      title: `${mode} Cluster`,
      subtitle: groupName ? `Group: ${groupName}` : '',
      badgeText: 'HA Enabled',
      badgeVariant: 'allow',
      items: [
        { label: 'Mode', value: mode },
        { label: 'Group Name', value: groupName },
        { label: 'Priority', value: firstStringFromRecord(ha, 'priority') },
        { label: 'Session Pickup', value: firstStringFromRecord(ha, 'session_pickup') },
        { label: 'Heartbeat Interfaces', value: hb },
        { label: 'Monitored Interfaces', value: joinedValues([ha.monitor]) },
        { label: 'Runtime Status', value: 'Unverified' },
      ],
    }
  }

  if (vendor === 'palo_alto') {
    const rows = asRows(sections.ha_configs)
    const multiple = scopedHa(rows)
    if (multiple) return multiple
    const ha = rows[0]
    const enabledFlag = ha ? String(ha.enabled ?? '').trim().toLowerCase() : ''
    const enabled = enabledFlag === 'yes' || enabledFlag === 'true' || enabledFlag === 'enable' || enabledFlag === '1'
    if (!enabled || !ha) {
      return {
        enabled: false,
        title: ['no', 'false', 'disable', '0'].includes(enabledFlag) ? 'Standalone' : 'Not reported',
        subtitle: ['no', 'false', 'disable', '0'].includes(enabledFlag) ? 'High Availability is disabled in the configuration.' : 'HA enablement is not confirmed by the available configuration.',
        badgeText: ['no', 'false', 'disable', '0'].includes(enabledFlag) ? 'Not Enabled' : 'Unknown',
        badgeVariant: 'muted',
        items: [{ label: 'Mode', value: ['no', 'false', 'disable', '0'].includes(enabledFlag) ? 'Standalone' : null }],
      }
    }
    const groupObj = asRecord(ha.group)
    const groupModeObj = asRecord(groupObj.mode)
    const topModeObj = asRecord(ha.mode)
    const modeObj = Object.keys(groupModeObj).length ? groupModeObj : topModeObj
    const modeKey = Object.keys(modeObj)[0] ?? ''
    const modeLabel = modeKey === 'active-active' ? 'Active-Active' : modeKey === 'active-passive' ? 'Active-Passive' : null
    const groupId = firstStringFromRecord(groupObj, 'group-id', 'group_id') ?? '—'
    const peerIp = firstStringFromRecord(groupObj, 'peer-ip', 'peer_ip') ?? '—'
    const ifaceObj = asRecord(ha.interface)
    const ha1Obj = asRecord(ifaceObj.ha1)
    const ha1Port = firstStringFromRecord(ha1Obj, 'port') ?? '—'
    const ha1Ip = firstStringFromRecord(ha1Obj, 'ip-address', 'ip_address') ?? '—'
    const ha2Obj = asRecord(ifaceObj.ha2)
    const ha2Ip = firstStringFromRecord(ha2Obj, 'ip-address', 'ip_address')
    const items: SystemOverviewItem[] = [
      { label: 'Mode', value: modeLabel },
      { label: 'Peer IP', value: peerIp },
      { label: 'HA1 Interface', value: ha1Port },
      { label: 'HA1 IP', value: ha1Ip },
      { label: 'Runtime Status', value: 'Unverified' },
    ]
    if (ha2Ip) {
      items.push({ label: 'HA2 IP', value: ha2Ip })
    }
    return {
      enabled: true,
      title: modeLabel ? `${modeLabel} Cluster` : 'HA Cluster',
      subtitle: `Group ID: ${groupId}`,
      badgeText: 'HA Enabled',
      badgeVariant: modeKey === 'active-active' ? 'info' : 'allow',
      items,
    }
  }

  const configured = (title: string, items: SystemOverviewItem[]): HaOverviewInfo => ({
    enabled: true, title, subtitle: '', badgeText: 'Configured evidence', badgeVariant: 'info',
    items: [...items, { label: 'Runtime Status', value: 'Unverified' }],
  })
  if (vendor === 'juniper_srx') {
    const rows = asRows(sections.juniper_chassis_cluster)
    const multiple = scopedHa(rows)
    if (multiple) return multiple
    if (rows.length) {
      const row = rows[0]
      const groups = asRows(sections.juniper_redundancy_groups).filter(group => group.scope === row.scope)
      return configured('Chassis cluster', [
        { label: 'Mode', value: 'Chassis cluster configuration' },
        { label: 'Cluster ID', value: firstStringFromRecord(row, 'cluster_id') },
        { label: 'Scope', value: firstText(row.scope) },
        { label: 'Redundancy Groups', value: groups.length ? groups.map(group => String(group.name)).join(', ') : null },
      ])
    }
  }
  if (vendor === 'cisco_asa') {
    const row = asRecord(asRecord(asRecord(data.source).failover).config)
    if (row.enabled === false) return { enabled: false, title: 'Standalone', subtitle: '', badgeText: 'Not Enabled', badgeVariant: 'muted', items: [{ label: 'Mode', value: 'Standalone' }] }
    if (row.enabled === true || row.unit_role || row.lan_interface) return configured('Failover configuration', [
      { label: 'Mode', value: row.enabled === true ? 'Failover enabled' : null },
      { label: 'Configured Role', value: firstText(row.unit_role) },
      { label: 'Failover Interface', value: firstText(row.lan_interface) },
      { label: 'State Link', value: firstText(row.state_link_interface) },
    ])
  }
  if (vendor === 'cisco_ftd') {
    const identity = asRecord(asRecord(data.source_metadata).device_identity_evidence)
    if (identity.ha_role || identity.ha_configured === true) return configured('Archived HA evidence', [
      { label: 'Mode', value: 'Archived HA evidence', detail: 'Does not establish deployed HA state' },
        { label: 'Archived Role Candidate', value: firstText(identity.ha_role) },
      { label: 'Identity Evidence', value: firstText(identity.status) },
    ])
  }
  if (vendor === 'checkpoint') {
    const clusters = asRows(sections.clusters)
    if (clusters.length) return configured('Management cluster objects', [
      { label: 'Mode', value: 'Cluster objects reported', detail: 'Management database evidence; not Gaia runtime state' },
      { label: 'Clusters', value: joinedValues(clusters.map(row => row.name)) },
    ])
  }
  return null
}

export function extendedSystemOverviewItems(
  data: ReportRow,
  audit?: Pick<import('../../source/types').OverviewAssessment, 'posture'> | null,
  lifecycle?: import('../../source/types').LifecycleCardData | null,
): SystemOverviewItem[] {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const base = systemOverviewFields(data)
  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const source = asRecord(data.source)
  const globals = asRows(sections.system_global)
  const asaSystem = asRecord(asRecord(source.management).system)
  const ntp = ntpOverview(data, sections)
  const timezone: SystemOverviewItem = { label: 'Timezone', value: firstText(source.time_zone, asaSystem.timezone_name, unambiguousText(globals.map(row => row.timezone))) }
  if (vendor !== 'fortigate' && vendor !== 'palo_alto') {
    const rows: SystemOverviewItem[] = [base.hostname, configuredManagementIp(data, sections), base.wan, base.dns, ntp, timezone, base.serial, base.firmware]
    if (vendor === 'cisco_ftd') {
      const identity = asRecord(asRecord(data.source_metadata).device_identity_evidence)
      rows.push({ label: 'Device Model', value: firstText(identity.model), detail: identity.model ? 'Archived identity candidate' : null })
    }
    if (vendor === 'cisco_asa' || vendor === 'juniper_srx') rows.push(
      { label: 'Internet Connectivity', value: audit?.posture?.internet ?? null, detail: audit?.posture?.internet_sub || null },
      { label: 'Local Hard Disk', value: audit?.posture?.disk ?? null, detail: audit?.posture?.disk_sub || null },
    )
    return rows
  }

  if (vendor === 'fortigate') {
    const sysGlobal = globals.length === 1 ? globals[0] : {}
    const modelFromLifecycle = lifecycle?.rows.find((row) => row.label === 'Hardware Model')?.value
    const model = firstText(modelFromLifecycle, summaryMeta.hardware_model)
    const httpPort = firstStringFromRecord(sysGlobal, 'admin_port')
    const httpsPort = firstStringFromRecord(sysGlobal, 'admin_sport')
    const sshPort = firstStringFromRecord(sysGlobal, 'admin_ssh_port')
    const explicit = Array.isArray(sysGlobal.explicit_fields) ? sysGlobal.explicit_fields : null
    const ports = [httpsPort && 'HTTPS ' + httpsPort, sshPort && 'SSH ' + sshPort].filter(Boolean).join(' · ')

    return [
      base.hostname,
      { label: 'Model', value: model && model !== 'Unknown' ? model : null },
      extractFortiGateMgmtIp(sections),
      base.wan,
      {
        label: 'Admin Ports',
        value: ports || null,
        detail: [httpPort && 'HTTP ' + httpPort, explicit && ['admin_port', 'admin_sport', 'admin_ssh_port'].some(key => sysGlobal[key] != null && !explicit.includes(key)) ? 'Includes source model defaults' : null].filter(Boolean).join(' · ') || null,
      },
      base.dns,
      ntp,
      base.serial,
      base.firmware,
      timezone,
      {
        label: 'Internet Connectivity',
        value: audit?.posture?.internet ?? null,
        detail: audit?.posture?.internet_sub || null,
      },
      {
        label: 'Local Hard Disk',
        value: audit?.posture?.disk ?? null,
        detail: audit?.posture?.disk_sub || null,
      },
    ]
  }

  // Palo Alto PAN-OS
  const settings = asRows(sections.system_settings)
  const sysSettings = settings.length === 1 ? settings[0] : {}
  const routeNode = asRecord(sysSettings.route)
  const routeEntry = Array.isArray(routeNode.entry) ? asRecord(routeNode.entry[0]) : asRecord(routeNode.entry)
  const routeNexthop = asRecord(routeEntry.nexthop)
  const defaultGw = firstText(
    nonEmptyText(sysSettings.default_gateway) !== '-' ? sysSettings.default_gateway : null,
    routeNexthop['ip-address'],
    routeNexthop.ip_address,
  )
  const ipv6Addr = nonEmptyText(sysSettings.ipv6_address)
  const ipv6Gw = nonEmptyText(sysSettings.ipv6_default_gateway)
  const panTimezone = nonEmptyText(sysSettings.timezone)
  const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)

  const setups = asRows(sections.device_setup_settings)
  const deviceSetup = setups.length === 1 ? setups[0] : {}
  const advNode = asRecord(deviceSetup.advanced_routing)
  const advRouting = firstText(sysSettings.advanced_routing, advNode.enable)
  const mgmtSetup = asRecord(deviceSetup.management)
  const dupMac = nonEmptyText(mgmtSetup['enable-duplicate-mac-detect'] ?? mgmtSetup.enable_duplicate_mac_detect)

  const items: SystemOverviewItem[] = [
    base.hostname,
    configuredManagementIp(data, sections),
    { label: 'Management Gateway', value: defaultGw },
    { label: 'IPv6 Address', value: ipv6Addr, detail: ipv6Gw ? `Default GW: ${ipv6Gw}` : null },
    { label: 'Software Version', value: swVersion },
    { label: 'Timezone', value: panTimezone },
    base.dns,
      ntp,
    base.serial,
    {
      label: 'Internet Connectivity',
      value: audit?.posture?.internet ?? null,
      detail: audit?.posture?.internet_sub || null,
    },
    {
      label: 'Local Hard Disk',
      value: audit?.posture?.disk ?? null,
      detail: audit?.posture?.disk_sub || null,
    },
  ]
  if (advRouting) {
    const isOn = advRouting.toLowerCase() === 'on' || advRouting.toLowerCase() === 'yes'
    items.push({ label: 'Advanced Routing', value: isOn ? 'On' : 'Off' })
  }
  if (dupMac) {
    const enabled = dupMac.toLowerCase() === 'yes'
    items.push({ label: 'Duplicate MAC Detect', value: enabled ? 'Enable' : 'Disable' })
  }
  return items
}

export function applianceHeroInfo(
  data: ReportRow,
  vendorDisplayName: string,
  lifecycle?: import('../../source/types').LifecycleCardData | null,
  audit?: import('../../source/types').SecurityAuditResponse | null,
): ApplianceHeroInfo {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const summary = asRecord(data.summary)
  const summaryMeta = asRecord(summary.source_metadata)
  const base = systemOverviewFields(data)
  const hostname = base.hostname.value ?? 'Unknown'
  const serial = base.serial.value
  const firmware = base.firmware.value

  const eyebrow = vendor === 'fortigate'
    ? 'FortiGate Appliance'
    : vendor === 'palo_alto'
      ? 'PAN-OS Appliance'
      : `${vendorDisplayName} Configuration`

  let subtitle = vendorDisplayName
  if (vendor === 'fortigate') {
    const model = firstText(
      lifecycle?.rows.find((row) => row.label === 'Hardware Model')?.value,
      summaryMeta.hardware_model,
    )
    const parts = [
      model && model !== 'Unknown' ? model : null,
      firmware ? `Firmware ${firmware}` : null,
      serial ? `S/N ${serial}` : null,
    ].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  } else if (vendor === 'palo_alto') {
    const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)
    const parts = [
      swVersion ? `PAN-OS ${swVersion}` : null,
      serial ? `S/N ${serial}` : null,
    ].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  } else {
    const candidate = vendor === 'cisco_ftd' ? asRecord(asRecord(data.source_metadata).device_identity_evidence) : {}
    const parts = [firstText(candidate.model), firmware ? `Version ${firmware}` : null, serial ? `S/N ${serial}` : null, vendor === 'cisco_ftd' && Object.keys(candidate).length ? 'Archived identity candidate' : null].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  }

  const badges: HeroBadgeItem[] = []
  if (lifecycle?.badge && (lifecycle.badge.variant === 'deny' || lifecycle.badge.variant === 'warn')) {
    badges.push({
      text: lifecycle.badge.text,
      variant: lifecycle.badge.variant,
    })
  }
  if (audit) {
    if (audit.exposure.length > 0) {
      const expCrit = audit.exposure.filter((item) => item.severity === 'critical').length
      badges.push({
        text: `Public Mgmt Exposed (${audit.exposure.length})`,
        variant: expCrit > 0 ? 'deny' : 'warn',
      })
    }
    const actionable = audit.quick_audit.high_count + audit.quick_audit.med_count
    if (actionable > 0) {
      badges.push({
        text: `Audit: ${actionable} Findings`,
        variant: audit.quick_audit.high_count > 0 ? 'deny' : 'warn',
        targetSection: 'Security Audit',
      })
    }
    if (audit.certificate_summary.expired > 0) {
      badges.push({
        text: `Expired Certs (${audit.certificate_summary.expired})`,
        variant: 'deny',
        targetSection: 'Security Audit',
      })
    } else if (audit.certificate_summary.expiring_soon > 0) {
      badges.push({
        text: `Certs Expiring Soon (${audit.certificate_summary.expiring_soon})`,
        variant: 'warn',
        targetSection: 'Security Audit',
      })
    }
  }

  return { eyebrow, title: hostname, subtitle, badges }
}


/** Overview presentation only: retain underlying report values and evidence. */
export function overviewPropertyItems(items: SystemOverviewItem[]): SystemOverviewItem[] {
  return items.flatMap(item => {
    if (item.label === 'Primary DNS' && item.detail?.startsWith('Secondary: ')) {
      return [{ ...item, detail: null }, { label: 'Secondary DNS', value: item.detail.slice('Secondary: '.length) }]
    }
    if (item.label === 'WAN IP / Netmask' || item.label === 'Default-route Interface IP') {
      const value = item.value
      const dottedMask = value?.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,3}(?:\.\d{1,3}){3})$/)
      const converted = dottedMask ? interfaceAddressDisplay(dottedMask[1] + ' ' + dottedMask[2]) : value
      const prefix = typeof converted === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(converted) && Number(converted.split('/')[1]) <= 32
      const displayed = prefix ? { ...item, label: item.label === 'WAN IP / Netmask' ? 'WAN IP / Prefix' : item.label, value: converted as string } : item
      return item.detail?.startsWith('Interface: ')
        ? [{ ...displayed, detail: null }, { label: item.label === 'Default-route Interface IP' ? 'Default-route Interface' : 'WAN Interface', value: item.detail.slice('Interface: '.length) }]
        : [displayed]
    }
    if (item.label === 'Internet Connectivity') {
      return [{ ...item, value: item.value === 'Connected (Direct Public IP)' ? 'Direct public IP configured' : item.value }]
    }
    return [item]
  })
}
