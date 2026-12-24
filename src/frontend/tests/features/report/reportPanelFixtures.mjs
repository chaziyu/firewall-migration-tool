export const SAMPLE_PM = {
  vendor: 'fortigate',
  vendor_label: 'FortiGate',
  hostname: 'FG-PM-TEST',
  subtitle: 'FortiGate-60F · FortiOS 7.4.9 · S/N FGT60F0001',
  summary: { pass: 1, warn: 1, fail: 1, info: 1, total: 4 },
  legend: [
    { label: 'Pass (green)', variant: 'success' },
    { label: 'Info (blue)', variant: 'info' },
    { label: 'Warn (amber)', variant: 'warn' },
    { label: 'Fail (red)', variant: 'danger' },
  ],
  rows: [
    { no: '1.1', category: 'Hardware Status', task: 'Hard Disk Space', status: 'Pass', finding: 'Yes (Onboard SSD)', guidance: 'Verify live disk < 80%.' },
    { no: '3.1', category: 'Product Life Cycle', task: 'Firewall Firmware Version', status: 'Fail', finding: 'FortiOS 6.4.14 (EOS)', guidance: 'Upgrade branch.' },
    { no: '6.5', category: 'Configuration', task: 'Firewall Date & Time', status: 'Warn', finding: 'Timezone mismatch', guidance: 'Set GMT+8.' },
    { no: '6.7', category: 'Configuration', task: 'High Availability', status: 'Info', finding: 'Standalone mode', guidance: 'Skip HA sync.' },
  ],
}

export const SAMPLE_SSL_TO_IPSEC = {
  has_ssl_vpn: true,
  vdom: 'root',
  vdoms: ['root', 'corp'],
  model: 'FGT60F',
  firmware: '7.4.9',
  servercert: 'Fortinet_Factory',
  is_factory_cert: true,
  require_client_cert: false,
  auth_mode: 'eap',
  auth_label: 'IKEv2 + EAP (PSK + User Group / LDAP / RADIUS)',
  wan_intf: 'wan1',
  listen_interfaces: ['wan1'],
  primary_pool: 'SSLVPN_POOL_1',
  ip_pools: ['SSLVPN_POOL_1'],
  portals_count: 1,
  ssl_policies_count: 1,
  referenced_groups: ['VPN_Staff'],
  warnings: ["SSL-VPN uses 'Fortinet_Factory' (self-signed)."],
  infos: ['IPSec uses UDP 500 & UDP 4500 (NAT-T) by default.'],
  ssl_policies: [
    {
      id: '10',
      name: 'SSL_To_LAN',
      status: 'Enable',
      srcintf: 'ssl.root',
      dstintf: 'internal',
      srcaddr: 'SSLVPN_POOL_1',
      dstaddr: 'CORP_LAN',
      service: 'ALL',
      action: 'ACCEPT',
      nat: 'Disable',
      schedule: 'always',
      groups: 'VPN_Staff',
      users: '-',
      profiles: 'av-profile: default',
    },
  ],
  gui_rows: [
    { parameter: 'Tunnel Name', recommended_value: 'RA-IPSec-IKEv2', notes: 'Custom Remote Access (Dial-up)' },
  ],
  cli_draft: 'config vpn ipsec phase1-interface\n    edit "RA-IPSec-IKEv2"\nend',
  forticlient_rows: [
    { setting: 'VPN Type', value: 'IPsec VPN (IKEv2)' },
  ],
  cutover_rows: [
    { step: '1', phase: 'Pre-Check', action: 'Install CA-signed server cert.' },
  ],
}

export const SAMPLE_AUDIT = {
  vendor: 'fortigate',
  certificates: [
    { name: 'valid-cert', store: 'Local', common_name: 'valid.example.test', san: '', issuer: 'CA', not_before: '', expires: '2030-01-01', days_left: '1100', status: 'Valid' },
    { name: 'gw-cert', store: 'Local', common_name: 'vpn.example.test', san: '', issuer: 'CA', not_before: '', expires: '2026-12-12', days_left: '14', status: 'Expiring Soon' },
  ],
  certificate_summary: { total: 2, expired: 0, expiring_soon: 1, valid: 1, no_pem: 0 },
  exposure: [{ interface: 'wan1', ip: '1.1.1.2', protocols: ['HTTPS'], note: 'Unrestricted', restricted: false, severity: 'critical', targets: [{ ip: '1.1.1.2', port: 443, protocol: 'HTTPS' }] }],
  posture: { internet: 'Connected', internet_sub: '', disk: 'Yes', disk_sub: '' },
  hygiene: { unused_objects: [], hygiene_issues: [], counts: { unused: 0, disabled: 0, broad: 0, extra: 0 }, cleanup_cli: '' },
  quick_audit: {
    findings: [
      { severity: 'High', category: 'Overly Permissive ANY-ANY Allow Rules', count: 1, details: 'R10 WAN -> LAN' },
    ],
    high_count: 1,
    med_count: 0,
    info_count: 0,
  },
}

export const SAMPLE_LIFECYCLE = {
  id: 'fg_lifecycle_card',
  vendor: 'fortigate',
  title: 'Lifecycle & Firmware',
  subtitle: 'Model & FortiOS branch support status · Fetching live data… (showing snapshot 2026-11-24)',
  source_label: 'Offline snapshot (2026-11-24)',
  snapshot_updated_at: '2026-11-24',
  needs_live_refresh: true,
  badge: { id: 'fg_lifecycle_badge', text: 'Lifecycle OK · Up to Date', variant: 'allow' },
  rows: [
    { label: 'Hardware Model', value: 'FortiGate-60F' },
    { label: 'Hardware End of Support (EOS)', value: '2027-01-10' },
    { label: 'Current Firmware', value: '7.4.13 (Branch 7.4)' },
    { label: 'Latest Firmware in Branch', value: '7.4.14 (Upgrade Available)' },
    { label: 'Branch End of Support (EOS)', value: '2026-09-30' },
  ],
  refresh_params: { vendor: 'fortigate', model: 'FG-60F', firmware: '7.4.13' },
}

export const reportProps = (vendor) => ({
  data: { vendor, source_evidence: { vendor, source_text: '' }, summary: { objects: {}, validation: { severity_counts: {} } }, sections: { interfaces: [], policies: [], validation: [] } },
  excelProfile: 'fast',
  onExcelProfileChange: () => {},
  exporting: false,
  exportStatus: '',
  onExport: () => {},
})

