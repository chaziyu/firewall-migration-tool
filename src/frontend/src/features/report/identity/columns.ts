const certificates = ['name', 'certificate_expiration', 'certificate_status']

const columns: Record<string, Record<string, string[]>> = {
  checkpoint: {
    user_groups: ['name', 'members', 'membership_status'],
  },
  fortigate: {
    local_users: ['name', 'authentication_summary', 'account_status', 'mfa_summary'],
    guest_users: ['user_id', 'id', 'type', 'expiration'],
    user_groups: ['name', 'group_type', 'members', 'identity_reference_count'],
    ldap_servers: ['name', 'server', 'port', 'secure'],
    radius_servers: ['name', 'server', 'radius_port', 'auth_type'],
    tacacs_servers: ['name', 'server', 'port', 'authen_type'],
    saml_servers: ['name', 'idp_entity_id', 'idp_single_sign_on_url'],
    kerberos_keytabs: ['name', 'principal', 'ldap_server'],
    fsso_servers: ['name', 'server', 'port'],
    fsso_groups: ['directory_group_name', 'directory_location', 'directory_domain', 'server_name', 'directory_policy_count'],
    fsso_pollings: ['id', 'server', 'status', 'port'],
    fortitokens: ['serial_number', 'status', 'assigned_users'],
    administrators: ['name', 'access_profile', 'authentication_summary', 'mfa_summary', 'trusted_hosts_summary'],
    admin_profiles: ['name', 'access_summary', 'identity_reference_count'],
    certificates: ['name', 'certificate_type', ...certificates.slice(1)],
    user_settings: ['auth_type', 'auth_timeout', 'auth_timeout_type', 'auth_portal_timeout'],
    password_policies: ['name', 'minimum_length', 'expire_days', 'reuse_password'],
  },
  palo_alto: {
    local_users: ['name', 'authentication_summary', 'account_status'],
    local_user_groups: ['name', 'members', 'identity_reference_count'],
    dynamic_user_groups: ['name', 'filter', 'identity_reference_count'],
    authentication_profiles: ['name', 'authentication_summary', 'auth_server_profile', 'mfa_summary'],
    authentication_sequences: ['name', 'authentication_profiles', 'use_domain_find_profile'],
    ldap_server_profiles: ['name', 'servers', 'ssl', 'ldap_type'],
    radius_server_profiles: ['name', 'servers', 'protocol'],
    tacplus_server_profiles: ['name', 'servers', 'protocol'],
    kerberos_server_profiles: ['name', 'servers'],
    saml_idp_server_profiles: ['name', 'entity_id', 'certificate'],
    mfa_server_profiles: ['name', 'mfa_vendor', 'base_uri'],
    administrators: ['name', 'access_profile', 'authentication_summary', 'mfa_summary'],
    admin_roles: ['name', 'role_scope', 'access_summary'],
    certificates: ['name', 'common_name', ...certificates.slice(1)],
    ssl_tls_service_profiles: ['name', 'certificate', 'protocol_settings'],
    user_id_agents: ['name', 'host', 'port', 'disabled'],
    user_id_settings: ['name', 'enable_probing', 'server_monitor'],
    group_mappings: ['name', 'server_profile', 'disabled', 'group_include_list'],
    password_profiles: ['name', 'expiration_period', 'expiration_warning_period'],
    password_complexities: ['name', 'minimum_length', 'password_history_count'],
  },
}

export function identityDefaultColumns(subsection: string, vendor: string, hasProjection: boolean) {
  return hasProjection ? columns[vendor]?.[subsection] : undefined
}

export const identityFieldLabels: Record<string, string> = {
  membership_status: 'Membership Evidence', distinguished_name: 'Distinguished Name',
  directory_group_name: 'Group Name', directory_location: 'Directory Location', directory_domain: 'Domain',
  directory_policy_count: 'Policy References',
  authentication_summary: 'Authentication', auth_server_profile: 'Server Profile',
  account_status: 'Status', mfa_summary: 'MFA', access_profile: 'Access Profile',
  account_status_evidence: 'Status Evidence',
  access_summary: 'Configured Access', access_profile_status: 'Profile Resolution',
  trusted_hosts_summary: 'Trusted Hosts', configured_trusted_hosts: 'Restricted Networks',
  configured_permissions: 'Configured Permissions', assigned_users: 'Assigned Accounts',
  identity_reference_count: 'References', identity_reference_occurrences: 'Reference Occurrences',
  certificate_type: 'Type', certificate_valid_from: 'Valid From', certificate_expiration: 'Expiration',
  certificate_status: 'Status', certificate_days_remaining: 'Days Remaining',
  subject_alternative_names: 'Subject Alternative Names', sha256_fingerprint: 'SHA-256 Fingerprint',
}
