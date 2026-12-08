import type { PortableCliRisk } from '../source/types'

export type CategoryOption = {
  id: string
  label: string
  description: string
  risk: PortableCliRisk
  defaultSelected: boolean
}

export const FORTIGATE_PORTABLE_CATEGORIES: CategoryOption[] = [
  {
    id: 'objects',
    label: 'Objects',
    description: 'Addresses, groups, services, schedules, VIPs, and IP pools.',
    risk: 'safe',
    defaultSelected: true,
  },
  {
    id: 'security_profiles',
    label: 'Security Profiles',
    description: 'AV, web/DNS filter, app control, IPS, SSL inspection, and profile groups.',
    risk: 'safe',
    defaultSelected: true,
  },
  {
    id: 'routing_sdwan',
    label: 'Routing & SD-WAN',
    description: 'Static routes, dynamic routing, policy routes, and SD-WAN.',
    risk: 'warn',
    defaultSelected: true,
  },
  {
    id: 'policies',
    label: 'Policies & NAT',
    description: 'Firewall policies, central SNAT, shaping, local-in, and DoS policies.',
    risk: 'warn',
    defaultSelected: true,
  },
  {
    id: 'vpn',
    label: 'VPN (IPsec & SSL)',
    description: 'IPsec tunnels and SSL VPN portals (PSK secrets guarded).',
    risk: 'warn',
    defaultSelected: false,
  },
  {
    id: 'users_auth',
    label: 'Users & Auth',
    description: 'Local users, groups, LDAP, RADIUS, TACACS+, and FSSO (passwords guarded).',
    risk: 'warn',
    defaultSelected: false,
  },
  {
    id: 'interfaces_zones',
    label: 'Interfaces & Zones',
    description: 'Interfaces, VLANs, zones, tunnels, and DHCP (port names vary by model).',
    risk: 'model_dependent',
    defaultSelected: false,
  },
  {
    id: 'system_ha',
    label: 'System, HA & Admin',
    description: 'Global settings, HA cluster, admin accounts, SNMP, and certificates.',
    risk: 'danger',
    defaultSelected: false,
  },
  {
    id: 'other',
    label: 'Other Sections',
    description: 'Remaining FortiOS sections not in the standard categories.',
    risk: 'model_dependent',
    defaultSelected: false,
  },
]

export const DEFAULT_CATEGORY_IDS = FORTIGATE_PORTABLE_CATEGORIES
  .filter((cat) => cat.defaultSelected)
  .map((cat) => cat.id)
