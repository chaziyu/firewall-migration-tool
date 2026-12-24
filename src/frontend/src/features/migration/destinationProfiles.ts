import type { DestinationEvidence } from './types'

type Profile = { context: string; version: string; mode: string; families: string[]; managed?: 'checkpoint' | 'fmc'; contextEditable?: boolean }
const srxFamilies = ['addresses', 'applications', 'interfaces', 'zones', 'static_routes', 'policies', 'nat']
const cpFamilies = ['objects', 'services', 'packages', 'layers', 'gateways', 'policies', 'nat']
const fmcFamilies = ['objects', 'services', 'zones', 'devices', 'policies', 'nat']

// These are the pair-owned evidence contracts, not inferred completeness.
export function destinationProfile(pairId: string): Profile | null {
  if (pairId === 'checkpoint_to_fortigate') return { context: 'root', version: '7.4.6', mode: 'central-nat', families: [], contextEditable: true }
  if (pairId === 'checkpoint_to_palo_alto') return { context: 'vsys1', version: '11.1', mode: 'standalone', families: [], contextEditable: true }
  if (pairId.endsWith('_to_checkpoint')) return { context: '', version: '1.8.1', mode: 'management', families: cpFamilies, managed: 'checkpoint', contextEditable: true }
  if (pairId.endsWith('_to_cisco_ftd')) return { context: '', version: '7.7.0', mode: 'fmc', families: fmcFamilies, managed: 'fmc', contextEditable: true }
  if (pairId.endsWith('_to_juniper_srx')) return { context: 'root', version: '25.2R1', mode: 'standalone', families: pairId.startsWith('fortigate_') ? [...srxFamilies, 'schedules'] : srxFamilies }
  if (pairId === 'fortigate_to_cisco_asa') return { context: 'single', version: '9.20', mode: 'routed', families: ['interfaces', 'objects', 'schedules', 'routes', 'access_rules', 'acl_bindings', 'nat'] }
  if (pairId === 'palo_alto_to_cisco_asa') return { context: 'single', version: '9.20', mode: 'routed', families: ['addresses', 'services', 'interfaces', 'static_routes', 'policies', 'nat', 'acl_bindings'] }
  return null
}

export function destinationSettings(pairId: string, context: string, completeFamilies: string[], manager: string, domainId: string): {
  metadata: DestinationEvidence['metadata']; values: Record<string, string>
} {
  const profile = destinationProfile(pairId)
  if (!profile) throw new Error('No explicit metadata contract for this pair')
  const scope = context.trim()
  if (!scope || (!profile.contextEditable && scope !== profile.context)) throw new Error('Select the required destination context')
  if (new Set(completeFamilies).size !== completeFamilies.length || completeFamilies.some((family) => !profile.families.includes(family))) throw new Error('Invalid completeness declaration')
  const metadata = { context: scope, version: profile.version, mode: profile.mode, complete_families: [...completeFamilies].sort() }
  if (profile.managed && !manager.trim()) throw new Error('Enter the destination Management/FMC server')
  if (profile.managed === 'checkpoint') return { metadata, values: { target_mode: 'existing', management_domain: scope, management_api_version: profile.version, management_target: manager.trim() } }
  if (profile.managed === 'fmc') {
    if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(domainId.trim())) throw new Error('Enter the FMC domain UUID')
    return { metadata, values: { target_mode: 'existing', manager_target: manager.trim(), domain_name: scope, domain_id: domainId.trim(), fmc_api_version: profile.version } }
  }
  if (pairId === 'checkpoint_to_fortigate') return { metadata, values: { target_vdom: scope, target_version: profile.version } }
  if (pairId === 'checkpoint_to_palo_alto') return { metadata, values: { target_vsys: scope, target_version: profile.version } }
  return { metadata, values: { target_context: scope, target_version: profile.version, target_mode: profile.mode } }
}
