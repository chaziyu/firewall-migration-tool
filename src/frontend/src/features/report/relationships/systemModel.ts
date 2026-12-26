import type { ReportRow } from '../reportFormatting'
import type { RelationshipGroup, RelationshipModel, RelationshipNode } from './model'
import type { ReferenceEdge } from './policyModel'
import { topologyModel, topologyNodes } from './networkModel.ts'

const text = (v: unknown): string => Array.isArray(v) ? v.map(text).filter(Boolean).join(', ') : ['string', 'number', 'boolean'].includes(typeof v) ? String(v) : ''
const record = (v: unknown): ReportRow => v && typeof v === 'object' && !Array.isArray(v) ? v as ReportRow : {}
const records = (v: unknown): ReportRow[] => Array.isArray(v) ? v.map(record) : []
const join = (...v: unknown[]) => v.map(text).filter(Boolean).join(' · ')
const human = (s: string) => s.replaceAll('_', ' ').replaceAll('-', ' ')
const values = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).map(text).filter(Boolean)
const configured = (label: string, v: unknown): RelationshipNode => ({ label, detail: text(v), status: 'configured' })
const fields = (row: ReportRow, keys: string[]) => keys.filter(k => text(row[k]) !== '').map(k => configured(human(k), row[k]))
const protocols = ['http', 'https', 'ssh', 'telnet', 'ping', 'snmp', 'response-pages', 'userid-service', 'userid-syslog-listener-ssl', 'userid-syslog-listener-udp', 'http-ocsp']
export function isSystemRelationshipSection(vendor: string, section: string) {
  return vendor === 'fortigate' ? ['ha_config', 'interfaces', 'interface_topology'].includes(section)
    : vendor === 'palo_alto' && ['ha_configs', 'interfaces', 'interface_topology', 'management_profiles', 'system_settings'].includes(section)
}
export function systemNeedsEvidence(vendor: string, section: string) {
  return isSystemRelationshipSection(vendor, section) && !['ha_configs', 'system_settings'].includes(section)
}
export function systemRelationshipModel(vendor: string, section: string, row: ReportRow, edges: ReferenceEdge[]): RelationshipModel {
  const ha = section === 'ha_config' || section === 'ha_configs'
  const groups = new Map<string, RelationshipGroup>()
  function add(label: string, nodes: RelationshipNode[], relation: RelationshipGroup['relation'] = 'associated') {
    if (!nodes.length) return
    const group: RelationshipGroup = groups.get(label) ?? { label, relation, nodes: [] }
    group.nodes.push(...nodes)
    groups.set(label, group)
  }
  if (section === 'interface_topology') {
    const selected = topologyNodes([row])
    const topology = topologyModel(selected, selected[0])
    // This inspector has one row, not the complete topology inventory. Do not fabricate navigation targets.
    for (const group of topology.groups) {
      if (group.label !== 'Existing topology findings') add(group.label, group.nodes.map(({ target: _target, ...node }) => {
        // Only the local topology viewer can navigate synthetic topology IDs.
        void _target
        return node
      }), group.relation)
    }
  }
  if (ha && vendor === 'fortigate') {
    add('Cluster configuration', fields(row, ['mode', 'group_id', 'group_name', 'priority', 'override', 'override_wait_time']))
    add('Session synchronization settings', fields(row, ['session_pickup', 'session_pickup_connectionless', 'session_pickup_expectation', 'session_pickup_nat', 'session_pickup_delay']))
    add('Heartbeat settings', fields(row, ['hbdev', 'hb_interval', 'hb_lost_threshold', 'unicast_hb', 'unicast_hb_peerip']))
    add('Configured monitor names', values(row.monitor).map(name => configured(name, 'Interface name in monitor list')))
    add('Reserved management settings', [...fields(row, ['ha_mgmt_status', 'ha_direct']), ...records(row.ha_mgmt_interfaces).map(r => configured(text(r.interface) || 'Reservation', join(r.gateway, r.gateway6, r.dst)))])
  } else if (ha) {
    const group = record(row.group), mode = record(row.mode ?? group.mode)
    add('Cluster configuration', [...fields(row, ['enabled']), ...fields(group, ['group-id', 'description', 'peer-ip', 'peer-ip-backup']), ...Object.keys(mode).filter(k => ['active-passive', 'active-active'].includes(k)).map(k => configured('Configured mode branch', k))])
    add('Election settings', fields(record(row.election_option ?? group['election-option']), ['device-priority', 'preemptive', 'heartbeat-backup']))
    add('Synchronization settings', fields(record(row.state_synchronization ?? group['state-synchronization']), ['enabled', 'synchronize']))
    const monitoring = record(row.monitoring ?? group.monitoring)
    const entries = (v: unknown): ReportRow[] => v == null ? [] : Array.isArray(v) ? records(v) : [record(v)]
    const entryName = (v: ReportRow) => text(record(v['@attributes']).name) || 'Unnamed group'
    const link = record(monitoring['link-monitoring'])
    add('Link monitoring settings', fields(link, ['enabled', 'failure-condition']))
    add('Configured link groups', entries(record(link['link-group']).entry).map(item => ({
      label: entryName(item), detail: join(item.enabled, item['failure-condition'], record(item.interface).member), status: 'source_only'
    })))
    const path = record(monitoring['path-monitoring']), pathGroup = record(path['path-group'])
    add('Path monitoring settings', fields(path, ['enabled', 'failure-condition']))
    add('Configured path groups', ['virtual-router', 'logical-router', 'vlan', 'virtual-wire'].flatMap(kind =>
      entries(record(pathGroup[kind]).entry).map(item => ({
        label: entryName(item), detail: join(kind, item.enabled, item['failure-condition'],
          entries(record(item['destination-ip-group']).entry).map(entryName)), status: 'source_only'
      }))))
    const ports = record(row.interface)
    add('Dedicated HA port assignments', ['ha1', 'ha1-backup', 'ha2', 'ha2-backup', 'ha3', 'ha3-backup'].flatMap(key => {
      const port = record(ports[key])
      return text(port.port) ? [{ label: text(port.port), detail: join(key, port['ip-address'], port.netmask, port.gateway), status: 'source_only' }] : []
    }))
    const reported = records(row.topology_relationships).filter(e => e.relation_type === 'ha-interface-assignment')
    add('HA topology evidence', reported.map(e => ({ label: text(e.target_name) || 'Dedicated port', detail: join(e.field, e.reason), status: 'source_only' })))
  } else if (vendor === 'fortigate') {
    add('Primary interface services', values(row.allowaccess).map(name => configured(name, 'Configured allowaccess')))
    add('IPv6 interface services', values(record(row.ipv6).ip6_allowaccess).map(name => configured(name, 'Configured ip6-allowaccess')))
    add('Secondary IP services', records(row.secondary_ips).flatMap(ip => values(ip.allowaccess).map(name => configured(name, join(ip.ip, 'Configured secondary IP allowaccess')))))
  } else if (section === 'management_profiles') {
    const settings = record(row.protocols)
    add('Protocol settings', protocols.filter(k => text(settings[k]) !== '').map(k => configured(k, settings[k])))
    add('Permitted IP entries', values(row.permitted_ips).map(ip => configured(ip, 'Configured source entry')))
  } else if (section === 'system_settings') {
    const settings = record(row.service)
    add('Management interface addresses', fields(row, ['ip_address', 'netmask', 'ipv6_address', 'default_gateway', 'ipv6_default_gateway']))
    add('Management service settings', [...protocols, 'icmp'].filter(k => text(settings['disable-' + k]) !== '').map(k => configured('disable-' + k, settings['disable-' + k])))
    add('Permitted IP entries', values(row.permitted_ip).map(ip => configured(ip, 'Configured source entry')))
  } else {
    add('Configured profile name', fields(row, ['management_profile']))
  }
  for (const edge of edges) {
    const associated = edge.category === 'Administrator scope associations' || edge.status === 'reported'
    const target = (edge.status === 'resolved' || (edge.category === 'Administrator scope associations' && edge.status === 'reported')) && edge.target ? edge.target : undefined
    add(edge.category, [{ label: edge.name, detail: join(human(edge.field), edge.scope, edge.reason), status: edge.status,
      evidence: associated ? undefined : { sourceId: edge.source_id, targetId: edge.target_id ?? undefined, field: edge.field, direction: edge.direction ?? 'outgoing' }, target }],
      associated ? 'associated' : 'direct')
  }
  if (!groups.size) groups.set('Reported configuration', { label: 'Reported configuration', relation: 'associated', nodes: [], empty: 'No explicit settings or references reported.' })
  return {
    root: { label: ha ? text(row.group_name ?? row.name) || 'HA configuration' : text(row.name ?? row.hostname) || 'Management configuration', detail: join(row.vdom ?? row.scope, ha ? 'Configured HA' : 'Configured management access') },
    groups: [...groups.values()], layout: 'network',
    note: section === 'interface_topology' ? 'Reported topology and management associations only. Physical links, effective access and live forwarding are not verified.' : ha ? 'Configuration of one backup only. Peer inventory, active/passive roles, heartbeat health, synchronization and failover state are unknown.'
      : 'Configured management services, source restrictions and reference associations only. No effective login authorization, reachability or public exposure is established. Missing settings are not assumed enabled or disabled.',
  }
}
