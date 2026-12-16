export const identityCategories = {
  fortigate: {
    'Users & Groups': ['local_users', 'guest_users', 'user_groups', 'remote_group_matches'],
    'Auth Servers': ['ldap_servers', 'radius_servers', 'tacacs_servers', 'saml_servers', 'kerberos_keytabs'],
    'Identity Connectors': ['fsso_servers', 'fsso_groups', 'fsso_pollings'],
    MFA: ['fortitokens'],
    Administrators: ['administrators', 'admin_profiles'],
    Certificates: ['certificates', 'ssh_local_cas', 'ssh_local_keys'],
    Settings: ['user_settings', 'password_policies'],
  },
  palo_alto: {
    'Users & Groups': ['local_users', 'local_user_groups', 'dynamic_user_groups'],
    'Auth Servers': ['ldap_server_profiles', 'radius_server_profiles', 'tacplus_server_profiles', 'kerberos_server_profiles', 'saml_idp_server_profiles'],
    'Auth Profiles': ['authentication_profiles', 'authentication_sequences'],
    'Identity Connectors': ['user_id_agents', 'user_id_settings', 'group_mappings'],
    MFA: ['mfa_server_profiles'],
    Administrators: ['administrators', 'admin_roles'],
    Certificates: ['certificates', 'ssl_tls_service_profiles'],
    Settings: ['password_profiles', 'password_complexities'],
  },
}

export function identityNavigation(section: string, vendor: string | undefined) {
  return section === 'Users & Auth' && (vendor === 'fortigate' || vendor === 'palo_alto')
    ? identityCategories[vendor]
    : undefined
}

export const identityTabLabels: Record<string, string> = {
  ldap_servers: 'LDAP', ldap_server_profiles: 'LDAP',
  radius_servers: 'RADIUS', radius_server_profiles: 'RADIUS',
  tacacs_servers: 'TACACS+', tacplus_server_profiles: 'TACACS+',
  saml_servers: 'SAML', saml_idp_server_profiles: 'SAML',
  kerberos_server_profiles: 'Kerberos',
  fsso_servers: 'FSSO Servers', fsso_groups: 'FSSO Groups', fsso_pollings: 'FSSO Polling',
  fortitokens: 'FortiTokens', password_complexities: 'Password Complexity',
}
