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
    for (const item of raw) {
      const formatted = formatIpMask(item)
      if (formatted) return formatted
    }
    return null
  }
  const text = nonEmptyText(raw)
  if (!text || isUnsetAddress(text)) return null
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
    const name = String(row.name ?? row.display_name ?? '').trim().toLowerCase()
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
    const extras = withIp.slice(1, 3).map((item) => (item.name ? `${item.name}: ${item.ip}` : item.ip))
    const extraDetail = withIp.length > 3 ? `${extras.join(', ')} +${withIp.length - 3} more` : extras.join(', ') || null
    return {
      label: defaultOnly ? 'Default-route Interface IP' : 'WAN IP / Netmask',
      value: withIp[0].ip,
      detail: extraDetail ?? (withIp[0].name && primaryLabel !== withIp[0].ip ? `Interface: ${withIp[0].name}` : null),
    }
  }

  const sysSettings = asRows(sections.system_settings).find((row) => nonEmptyText(row.ip_address))
  if (sysSettings) {
    const ip = nonEmptyText(sysSettings.ip_address)!
    const mask = nonEmptyText(sysSettings.netmask)
    return { label: 'Mgmt IP / Netmask', value: mask ? `${ip}/${mask}` : ip }
  }
  return { label: 'WAN IP / Netmask', value: null }
}

function extractSystemDns(data: ReportRow, sections: ReportRow): SystemOverviewItem {
  for (const row of asRows(sections.system_dns)) {
    const primary = nonEmptyText(row.primary)
    const secondary = nonEmptyText(row.secondary)
    const cleanPrimary = primary && !isUnsetAddress(primary) ? primary : null
    const cleanSecondary = secondary && !isUnsetAddress(secondary) ? secondary : null
    if (cleanPrimary || cleanSecondary) {
      return {
        label: 'Primary DNS',
        value: cleanPrimary,
        detail: cleanSecondary ? `Secondary: ${cleanSecondary}` : null,
      }
    }
  }
  for (const row of asRows(sections.system_settings)) {
    const dns = asRecord(row.dns_setting)
    const servers = asRecord(dns.servers)
    const primary = firstText(servers.primary, dns.primary)
    const secondary = firstText(servers.secondary, dns.secondary)
    if (primary || secondary) {
      return {
        label: 'Primary DNS',
        value: primary,
        detail: secondary ? `Secondary: ${secondary}` : null,
      }
    }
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
  const asaDns = asRecord(asRecord(asRecord(data.source).management).dns)
  const asaPrimary = firstText(asaDns.primary, Array.isArray(asaDns.name_servers) ? asaDns.name_servers[0] : null)
  const asaSecondary = firstText(asaDns.secondary, Array.isArray(asaDns.name_servers) ? asaDns.name_servers[1] : null)
  if (asaPrimary || asaSecondary) {
    return {
      label: 'Primary DNS',
      value: asaPrimary,
      detail: asaSecondary ? `Secondary: ${asaSecondary}` : null,
    }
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

export function systemOverviewItems(data: ReportRow): SystemOverviewItem[] {
  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const rootMeta = asRecord(data.source_metadata)
  const ftd = data.vendor === 'cisco_ftd'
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
    ...systemGlobal.map((row) => row.hostname),
    ...systemSettings.map((row) => row.hostname),
    source.hostname,
    asaSystem.hostname,
  )

  const serialNumber = firstText(
    identity.serial_number,
    summaryMeta.serial_number,
    rootMeta.serial_number,
    rootMeta.serial,
    ...systemSettings.map((row) => row.device_serial),
    ...scopes.map((row) => row.device_serial),
  )

  const firmwareVersion = ftd && (rootMeta.source_plane === 'fmc-backup' || data.source_plane === 'fmc-backup')
    ? firstText(identity.firmware)
    : firstText(
    identity.firmware,
    summaryMeta.fortios_version,
    data.source_version,
    summary.source_version,
    source.version,
    rootMeta.version,
    rootMeta.api_version,
    asaSystem.version,
  )

  return [
    { label: 'Hostname', value: hostname },
    extractSystemWan(sections, ftd),
    extractSystemDns(data, sections),
    { label: 'Serial Number', value: serialNumber },
    { label: 'Firmware Version', value: firmwareVersion },
  ]
}

function extractFortiGateMgmtIp(sections: ReportRow): SystemOverviewItem {
  const interfaces = asRows(sections.interfaces)
  const activeInterfaces = interfaces.filter((row) => !isInactiveInterface(row))

  // 1. HA dedicated management reservation
  const ha = asRows(sections.ha_config)[0]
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
  const sysGlobal = asRows(sections.system_global)[0]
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

  if (vendor === 'fortigate') {
    const ha = asRows(sections.ha_config)[0]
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
    const groupName = firstStringFromRecord(ha, 'group_name') ?? '—'
    const hb = firstStringFromRecord(ha, 'hbdev')
      || (Array.isArray(ha.monitor) && ha.monitor.length ? ha.monitor.map(String).join(', ') : null)
      || '—'
    return {
      enabled: true,
      title: `${mode} Cluster`,
      subtitle: `Group: ${groupName}`,
      badgeText: 'HA Enabled',
      badgeVariant: 'allow',
      items: [
        { label: 'Mode', value: mode },
        { label: 'Group Name', value: groupName },
        { label: 'Priority', value: firstStringFromRecord(ha, 'priority') ?? '—' },
        { label: 'Session Pickup', value: firstStringFromRecord(ha, 'session_pickup') ?? 'disable' },
        { label: 'Heartbeat Interfaces', value: hb },
      ],
    }
  }

  if (vendor === 'palo_alto') {
    const ha = asRows(sections.ha_configs)[0]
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

  return null
}

export function extendedSystemOverviewItems(
  data: ReportRow,
  audit?: Pick<import('../../source/types').OverviewAssessment, 'posture'> | null,
  lifecycle?: import('../../source/types').LifecycleCardData | null,
): SystemOverviewItem[] {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const base = systemOverviewItems(data)
  if (vendor === 'cisco_ftd') {
    const identity = asRecord(asRecord(data.source_metadata).device_identity_evidence)
    const managementIp = firstText(identity.management_ip)
    const model = firstText(identity.model)
    return [...base, ...(managementIp ? [{ label: 'Management IP', value: managementIp }] : []),
      ...(model ? [{ label: 'Device Model', value: model }] : [])]
  }
  if (vendor !== 'fortigate' && vendor !== 'palo_alto') {
    if (vendor !== 'cisco_asa' && vendor !== 'juniper_srx') return base
    return [...base,
      { label: 'Internet Connectivity', value: audit?.posture?.internet ?? null, detail: audit?.posture?.internet_sub || null },
      { label: 'Local Hard Disk', value: audit?.posture?.disk ?? null, detail: audit?.posture?.disk_sub || null },
    ]
  }

  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)

  if (vendor === 'fortigate') {
    const sysGlobal = asRows(sections.system_global)[0] ?? {}
    const modelFromLifecycle = lifecycle?.rows.find((row) => row.label === 'Hardware Model')?.value
    const model = firstText(modelFromLifecycle, summaryMeta.hardware_model)
    const httpPort = firstStringFromRecord(sysGlobal, 'admin_port') ?? '80'
    const httpsPort = firstStringFromRecord(sysGlobal, 'admin_sport') ?? '443'
    const sshPort = firstStringFromRecord(sysGlobal, 'admin_ssh_port') ?? '22'
    const hasGlobal = asRows(sections.system_global).length > 0

    return [
      base[0], // Hostname
      { label: 'Model', value: model && model !== 'Unknown' ? model : null },
      extractFortiGateMgmtIp(sections),
      base[1], // WAN IP / Netmask
      {
        label: 'Admin Ports',
        value: hasGlobal ? `HTTPS ${httpsPort} · SSH ${sshPort}` : null,
        detail: hasGlobal ? `HTTP ${httpPort}` : null,
      },
      base[2], // Primary DNS
      base[3], // Serial Number
      base[4], // Firmware Version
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
  const sysSettings = asRows(sections.system_settings)[0] ?? {}
  const mgmtIp = nonEmptyText(sysSettings.ip_address)
  const netmask = nonEmptyText(sysSettings.netmask)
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
  const timezone = nonEmptyText(sysSettings.timezone)
  const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)

  const deviceSetup = asRows(sections.device_setup_settings)[0] ?? {}
  const advNode = asRecord(deviceSetup.advanced_routing)
  const advRouting = firstText(sysSettings.advanced_routing, advNode.enable)
  const mgmtSetup = asRecord(deviceSetup.management)
  const dupMac = nonEmptyText(mgmtSetup['enable-duplicate-mac-detect'] ?? mgmtSetup.enable_duplicate_mac_detect)

  const items: SystemOverviewItem[] = [
    base[0], // Hostname
    { label: 'Management IP', value: mgmtIp, detail: netmask ? `Netmask: ${netmask}` : null },
    { label: 'Default Gateway', value: defaultGw },
    { label: 'IPv6 Address', value: ipv6Addr, detail: ipv6Gw ? `Default GW: ${ipv6Gw}` : null },
    { label: 'Software Version', value: swVersion },
    { label: 'Timezone', value: timezone },
    base[2], // Primary DNS
    base[3], // Serial Number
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
    items.push({ label: 'Duplicate IP Detect', value: enabled ? 'Enable' : 'Disable' })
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
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const base = systemOverviewItems(data)
  const hostname = base[0]?.value ?? 'Unknown'
  const serial = base[3]?.value
  const firmware = base[4]?.value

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
    const sysSettings = asRows(sections.system_settings)[0] ?? {}
    const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)
    const timezone = nonEmptyText(sysSettings.timezone)
    const parts = [
      swVersion ? `PAN-OS ${swVersion}` : null,
      timezone,
      serial ? `S/N ${serial}` : null,
    ].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  } else {
    const parts = [firmware ? `Version ${firmware}` : null, serial ? `S/N ${serial}` : null].filter(Boolean)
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
