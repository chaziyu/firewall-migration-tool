const categories: Record<string, string[]> = {
  'Profile Groups': ['profile_groups', 'security_profile_groups'],
  IPS: ['ips_sensors', 'ips_settings'],
  Vulnerability: ['vulnerability_profiles'],
  Antivirus: ['antivirus_profiles', 'antivirus_settings'],
  'Anti-Spyware': ['anti_spyware_profiles'],
  'Web Filter': ['webfilter_profiles', 'urlfilter_tables', 'webfilter_local_categories', 'webfilter_local_ratings', 'webfilter_overrides', 'webfilter_search_engines'],
  'DNS Filter': ['dnsfilter_profiles', 'dns_domain_filter_tables'],
  'Application Control': ['application_lists'],
  'SSL/SSH': ['ssl_ssh_profiles'],
  DLP: ['dlp_profiles', 'dlp_dependencies'],
  'URL Filtering': ['url_filtering_profiles'],
  WildFire: ['wildfire_profiles'],
  Decryption: ['decryption_profiles'],
  More: ['file_filter_profiles', 'emailfilter_profiles', 'voip_profiles', 'waf_profiles', 'file_blocking_profiles', 'data_filtering_profiles', 'dos_protection_profiles', 'icap_profiles', 'virtual_patch_profiles'],
  Automation: ['automation_stitches', 'automation_triggers', 'automation_actions'],
}

export const shortLabels: Record<string, string> = {
  ips_sensors: 'IPS Sensors', ips_settings: 'IPS Settings', antivirus_profiles: 'Antivirus Profiles',
  antivirus_settings: 'Antivirus Settings', webfilter_profiles: 'Web Filter Profiles',
  urlfilter_tables: 'URL Filter Tables', dnsfilter_profiles: 'DNS Filter Profiles',
  dns_domain_filter_tables: 'Domain Filter Tables', dlp_profiles: 'DLP Profiles', dlp_dependencies: 'DLP Dependencies',
  automation_stitches: 'Stitches', automation_triggers: 'Triggers', automation_actions: 'Actions',
  file_filter_profiles: 'File Filter', emailfilter_profiles: 'Email Filter', voip_profiles: 'VoIP',
  waf_profiles: 'WAF', file_blocking_profiles: 'File Blocking', data_filtering_profiles: 'Data Filtering',
  dos_protection_profiles: 'DoS Protection', webfilter_local_categories: 'Local Categories',
  webfilter_local_ratings: 'Local Ratings', webfilter_overrides: 'Overrides',
  webfilter_search_engines: 'Search Engines', icap_profiles: 'ICAP Profiles', virtual_patch_profiles: 'Virtual Patch Profiles',
}

// FMC categories organize archived sections without changing their source keys.
const fmcCategories: Record<string, Record<string, string[]>> = {
  'Security Profiles': {
    Inspection: ['intrusion_policies', 'intrusion_rule_overrides', 'variable_sets', 'network_analysis_policies', 'fmc_protocol_inspection', 'inspection_settings'],
    'Content Policies': ['file_policies', 'dns_policies', 'decryption_policies'],
    'Security Intelligence': ['security_intelligence', 'security_intelligence_policies', 'url_reputation'],
    'Inspection Metadata': ['network_discovery', 'rule_classifications'],
  },
  Objects: {
    'Network Objects': ['addresses', 'address_groups', 'security_zones', 'network_objects', 'network_groups'],
    'Service Objects': ['services', 'service_groups', 'protocol_port_objects'],
    'Application Objects': ['applications', 'application_groups', 'application_filters'],
    'URL & File Objects': ['url_objects', 'url_categories', 'file_lists'],
    'Other Objects': ['generated_objects', 'geolocation_configuration', 'regions'],
  },
  'Users & Auth': {
    'Identity Policies': ['identity_policies'],
    'Realms & Users': ['realms', 'fmc_users', 'realm_users', 'realm_user_groups', 'local_realm_users'],
    Certificates: ['certificates', 'external_ca_metadata'],
  },
  VPN: {
    'Tunnels': ['vpn_tunnels', 'vpn_phase2'],
    'Remote Access': ['ra_vpn_policies', 'ra_vpn_connection_profiles', 'group_policies', 'address_pools'],
    'Cryptography': ['ike_policies', 'ipsec_proposals'],
    'VPN Settings': ['vpn_policy_settings'],
  },
}

export function fmcCategoryMapping(section: string, vendor?: string, format?: unknown) {
  return vendor === 'cisco_ftd' && format === 'fmc-backup-session-v1' ? fmcCategories[section] : undefined
}

export function categoryOf(key: string, mapping?: Record<string, string[]>) {
  const groups = mapping ?? categories
  return Object.keys(groups).find(label => groups[label].includes(key)) ?? (mapping ? 'Other' : undefined)
}

export function navigationGroups(keys: string[], choices: Record<string, string>, mapping?: Record<string, string[]>) {
  const groups = new Map<string, string[]>()
  const order = mapping && Object.values(mapping).flat()
  const available = new Set(keys)
  const ordered = order ? [...order.filter(key => available.has(key)), ...keys.filter(key => !order.includes(key))] : keys
  for (const key of ordered) {
    const label = categoryOf(key, mapping) ?? key
    if (!groups.has(label)) groups.set(label, [])
    groups.get(label)!.push(key)
  }
  return Array.from(groups, ([label, items]) => ({
    label, items, target: items.includes(choices[label]) ? choices[label] : items[0],
  }))
}
