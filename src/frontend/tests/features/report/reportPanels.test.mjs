import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import {
  fieldLabel,
  isLifecycleCardData,
  reportSections,
} from '../../../src/features/report/reportPresentation.ts'
import {
  createHookHarness,
  createSharedVite,
  loadCjs,
  loadSourceReport,
  nodes,
} from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

const SAMPLE_PM = {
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

const SAMPLE_SSL_TO_IPSEC = {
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

const SAMPLE_AUDIT = {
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

const SAMPLE_LIFECYCLE = {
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

const reportProps = (vendor) => ({
  data: { vendor, source_evidence: { vendor, source_text: '' }, summary: { objects: {}, validation: { severity_counts: {} } }, sections: { interfaces: [], policies: [], validation: [] } },
  excelProfile: 'fast',
  onExcelProfileChange: () => {},
  exporting: false,
  exportStatus: '',
  onExport: () => {},
})

test('lazy report panels load their own stylesheets', () => {
  for (const panel of ['SecurityAuditPanel', 'PmLookupPanel']) {
    const source = readFileSync(new URL(`../../../src/features/report/${panel}.tsx`, import.meta.url), 'utf8')
    assert.ok(source.includes(`import './${panel}.css'`), panel)
  }
})

test('PmLookupPanel renders triage sorting and neutral accent rows without top hero card or Copy Finding', async () => {
  const { PmLookupPanel } = await vite.load('/src/features/report/PmLookupPanel.tsx')
  const html = renderToStaticMarkup(createElement(PmLookupPanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    initialData: SAMPLE_PM,
  }))
  assert.ok(!html.includes('backup-config verifiable Preventive Maintenance checks'))
  assert.ok(!html.includes('fw-hero-card'))
  assert.ok(html.includes('aria-pressed="true"'))
  assert.ok(html.includes('report-table fw-table report-static-table'))
  assert.match(html, />All<\/span><span[^>]*>4<\/span>/)
  assert.match(html, />Pass<\/span><span[^>]*>1<\/span>/)
  assert.match(html, />Warn<\/span><span[^>]*>1<\/span>/)
  assert.match(html, />Fail<\/span><span[^>]*>1<\/span>/)
  assert.match(html, />Info<\/span><span[^>]*>1<\/span>/)
  assert.ok(!html.includes('Triage Order'))
  assert.ok(!html.includes('Report Order'))
  assert.ok(!html.includes('PM Excel'))
  assert.ok(!html.includes('⬇ CSV'))
  assert.ok(!html.includes('Copy Finding'))
  assert.ok(!html.includes('fw-pm-row-pass'))
  assert.match(html, /inventory-tone-neutral[^>]*>Pass</)
  assert.ok(html.includes('fw-pm-row-fail'))
  assert.ok(html.includes('fw-pm-row-warn'))
  assert.ok(!html.includes('fw-pm-row-info'))
  assert.match(html, /inventory-tone-muted[^>]*>Info</)
  assert.ok(!html.includes('row-success'))
  assert.ok(html.includes('Yes (Onboard SSD)'))
})

test('PmLookupPanel sorts in triage order and filters rows', () => {
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadCjs('../src/features/report/PmLookupPanel.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../source/sourceApi': { fetchPmLookup: async () => SAMPLE_PM },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
    '../../components/templates': { FilterToolbar: 'FilterToolbar', TabBar: 'TabBar' },
  })
  const render = () => {
    resetCursor()
    return nodes(modExports.PmLookupPanel({
      vendor: 'fortigate',
      sourceEvidence: { vendor: 'fortigate', source_text: '' },
      initialData: SAMPLE_PM,
    }))
  }

  let tree = render()
  assert.equal(tree.filter((n) => n.type === 'tr').length, 5) // header + 4 rows
  const bodyRows = tree.filter((n) => n.type === 'tr' && nodes(n).some(child => child.type === 'td'))
  assert.deepEqual(
    bodyRows.map((tr) => nodes(tr).find((n) => n.type === 'td')?.props?.children),
    ['3.1', '6.5', '6.7', '1.1'],
  )
  assert.equal(tree.some((n) => n.type === 'button' && (n.props?.children === 'Triage Order' || n.props?.children === 'Report Order')), false)

  const statusTabs = tree.find(n => n.type === 'TabBar')
  assert.equal(statusTabs.props.activeId, 'all')
  assert.ok(statusTabs.props.tabs.some(tab => tab.id === 'fail' && tab.count === 1))
  statusTabs.props.onChange('fail')
  tree = render()
  assert.equal(tree.filter((n) => n.type === 'tr').length, 2) // header + 1 fail row
  assert.ok(tree.some((n) => n.type === 'td' && n.props.children === '3.1'))
})

test('SslToIpsecPanel starts in compact review and keeps VDOM selection accessible', async () => {
  const { SslToIpsecPanel } = await vite.load('/src/features/report/SslToIpsecPanel.tsx')
  const html = renderToStaticMarkup(createElement(SslToIpsecPanel, {
    vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, initialData: SAMPLE_SSL_TO_IPSEC,
  }))
  for (const value of ['SSL-to-IPsec Migration', 'Migration settings', 'Fortinet_Factory', 'Migration notes', 'Select SSL-VPN VDOM', 'Configure', 'Output', 'Preview migration']) assert.ok(html.includes(value), value)
  assert.ok(!html.includes('Copy full CLI'))
  assert.ok(html.includes('SSL_To_LAN'))
  assert.ok(html.includes('unverified proposal'))
  const emptyHtml = renderToStaticMarkup(createElement(SslToIpsecPanel, {
    vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' },
    initialData: { has_ssl_vpn: false, vdom: 'root', vdoms: ['root', 'corp'], model: 'FGT60F', firmware: '7.4.9' },
  }))
  assert.ok(emptyHtml.includes('No active SSL-VPN configuration detected'))
  assert.ok(emptyHtml.includes('Select SSL-VPN VDOM'))
})

test('SSL-to-IPsec grouping preserves distinct warning evidence and CLI previews preserve original text', async () => {
  const { groupMigrationWarnings, migrationCliViews } = await vite.load('/src/features/report/presentation/sslToIpsecWorkspace.ts')
  const warnings = ['No listening interface reported', 'No explicit SSL VPN listener found', 'No firewall policies found', 'Unknown future warning']
  const groups = groupMigrationWarnings([...warnings, warnings[0]])
  assert.deepEqual(groups.flatMap(group => group.items), warnings)
  assert.equal(groups[0].title, 'Listener interface')
  const cli = '# draft\nconfig vpn ipsec phase1-interface\n    edit "x"\n    next\nend\n\nconfig vpn ipsec phase2-interface\nend'
  const views = migrationCliViews(cli)
  assert.equal(views[0].text, cli)
  assert.deepEqual(views.map(view => view.id), ['full', 'phase1', 'phase2'])
  assert.equal(views[1].text, 'config vpn ipsec phase1-interface\n    edit "x"\n    next\nend')
  assert.equal(views[1].startLine, 2)
  assert.deepEqual(migrationCliViews('config vpn ipsec phase1-interface').map(view => view.id), ['full'])
})

test('SourceReport exposes SSL-to-IPSec Assistant under VPN only for FortiGate', () => {
  const renderFor = (vendor, sections) => {
    const { hooks, resetCursor } = createHookHarness()
    const modExports = loadSourceReport(hooks)
    const render = () => {
      resetCursor()
      return nodes(modExports.SourceReport({
        data: {
          vendor,
          source_evidence: { vendor, source_text: 'cfg', source_name: 'fw.conf' },
          sections,
        },
        activeSection: 'VPN',
        exportStatus: '',
      }))
    }
    return { render }
  }

  const fg = renderFor('fortigate', { ssl_vpn_settings: [{ servercert: 'Fortinet_Factory' }] })
  let tree = fg.render()
  const assistantTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'SSL-to-IPSec Assistant')
  assert.ok(assistantTab)
  assert.ok(tree.some((n) => n.props?.children === 'Open SSL-to-IPSec Assistant →'))

  assistantTab.props.onClick()
  tree = fg.render()
  assert.ok(tree.some((n) => n.type === 'SslToIpsecPanel'))

  const pa = renderFor('palo_alto', { ike_gateways: [{ name: 'gw1' }] })
  const paTree = pa.render()
  assert.equal(paTree.find((n) => n.props?.role === 'tab' && n.props?.children === 'SSL-to-IPSec Assistant'), undefined)
})

test('Phase 3 panels render forms and results cleanly for FortiGate and Palo Alto', async () => {
  const { PolicyLookupPanel } = await vite.load('/src/features/report/PolicyLookupPanel.tsx')
  const { RouteLookupPanel } = await vite.load('/src/features/report/RouteLookupPanel.tsx')
  const { PacketTracePanel } = await vite.load('/src/features/report/PacketTracePanel.tsx')
  const { ConfigDiffPanel } = await vite.load('/src/features/report/ConfigDiffPanel.tsx')

  const fgSections = {
    interfaces: [{ name: 'internal', vdom: 'root' }, { name: 'wan1', vdom: 'root' }],
    zones: [{ name: 'Z_LAN' }],
    policies: [{ policy_id: 1, vdom: 'root' }],
  }
  const paSections = {
    interfaces: [{ name: 'ethernet1/1' }],
    zones: [{ name: 'trust' }, { name: 'untrust' }],
    virtual_routers: [{ name: 'default' }],
    security_rules: [{ name: 'Allow', vsys: 'vsys1' }],
  }

  const polHtml = renderToStaticMarkup(createElement(PolicyLookupPanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    sections: fgSections,
  }))
  assert.ok(polHtml.includes('Policy Lookup'))
  assert.ok(polHtml.includes('Evaluate Policy'))
  assert.ok(polHtml.includes('Z_LAN'))

  const routeHtml = renderToStaticMarkup(createElement(RouteLookupPanel, {
    vendor: 'palo_alto',
    sourceEvidence: { vendor: 'palo_alto', source_text: '' },
    sections: paSections,
  }))
  assert.ok(routeHtml.includes('Route Lookup'))
  assert.ok(routeHtml.includes('Lookup Route'))
  assert.ok(routeHtml.includes('default'))

  const traceHtml = renderToStaticMarkup(createElement(PacketTracePanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    sections: fgSections,
  }))
  assert.ok(traceHtml.includes('Packet Trace'))
  assert.ok(traceHtml.includes('Trace Packet'))
  assert.ok(traceHtml.includes('Auto (reverse route)'))
  assert.doesNotMatch(traceHtml, /Check return path symmetry|type="checkbox"/)

  const diffHtml = renderToStaticMarkup(createElement(ConfigDiffPanel, {
    vendor: 'palo_alto',
    sourceEvidence: { vendor: 'palo_alto', source_text: '' },
    currentFilename: 'fw-baseline.xml',
  }))
  assert.ok(diffHtml.includes('fw-compare-baseline-row'))
  assert.ok(diffHtml.includes('fw-compare-upload'))
  assert.ok(diffHtml.includes('Drop comparison configuration here'))
  assert.ok(!diffHtml.includes('fw-diff-snapshots'))
  assert.ok(!diffHtml.includes('Firewall-Aware Structural Config Diff'))
  assert.ok(diffHtml.includes('fw-baseline.xml'))
  assert.ok(!diffHtml.includes('Compare Configs'))
  assert.ok(diffHtml.includes('Automatically compares on selection'))
  assert.ok(!diffHtml.includes('Retry comparison'))

  const juniperDiffHtml = renderToStaticMarkup(createElement(ConfigDiffPanel, {
    vendor: 'juniper_srx',
    sourceEvidence: { vendor: 'juniper_srx', source_text: '' },
    currentFilename: 'fw-baseline.set',
  }))
  assert.ok(juniperDiffHtml.includes('fw-compare-baseline-row'))
  assert.ok(!juniperDiffHtml.includes('Typed Junos Configuration Diff'))
  assert.ok(juniperDiffHtml.includes('.set,.txt,.conf'))
  assert.ok(juniperDiffHtml.includes('coverage is limited to supported configuration evidence'))
})

test('SourceReport wires Overview sub-tabs, Policy Lookup tab, and Route Lookup tab for FG/PA', () => {
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadSourceReport(hooks)

  const fgData = {
    vendor: 'fortigate',
    source_evidence: { vendor: 'fortigate', source_text: 'config system global', source_name: 'edge.conf' },
    sections: {
      policies: [{ policy_id: 1, name: 'Allow' }],
      interfaces: [{ name: 'port1' }],
    },
  }
  let activeSection = 'Overview'
  const render = () => {
    resetCursor()
    return nodes(modExports.SourceReport({
      data: fgData,
      activeSection,
      onSectionChange(next) { activeSection = next },
      exportStatus: '',
    }))
  }

  let tree = render()
  const traceTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Trace Packet')
  const diffTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Compare Config')
  assert.ok(traceTab && diffTab)

  traceTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'PacketTracePanel'))

  diffTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'ConfigDiffPanel'))

  activeSection = 'Policies & NAT'
  tree = render()
  const polTab = tree.find((n) => n.props?.role === 'tab' && n.props?.children === 'Policy Lookup')
  assert.ok(polTab)
  polTab.props.onClick()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'PolicyLookupPanel'))
  assert.ok(!tree.some((n) => n.props?.className === 'report-toolbar fw-table-toolbar'))

  activeSection = 'Interfaces & Network'
  tree = render()
  assert.ok(!tree.some(n => n.props?.role === 'tab' && n.props?.children === 'Route Lookup'))
  const routeAction = tree.find(n => n.type === 'button' && n.props?.children === 'Route Lookup') ?? tree.find(n => typeof n.props?.onOpenRouteLookup === 'function')
  assert.ok(routeAction)
  ;(routeAction.props.onOpenRouteLookup ?? routeAction.props.onClick)()
  tree = render()
  assert.ok(tree.some((n) => n.type === 'RouteLookupPanel'))
})

test('SourceReport exposes Juniper Config Diff and configuration-only Route Lookup without packet trace', () => {
  const { hooks, resetCursor } = createHookHarness()
  const { SourceReport } = loadSourceReport(hooks)
  const data = {
    vendor: 'juniper_srx',
    source_evidence: { vendor: 'juniper_srx', source_text: 'set system host-name edge', source_name: 'edge.set' },
    sections: { interfaces: [{ name: 'ge-0/0/0' }] },
  }
  let activeSection = 'Overview'
  const render = () => {
    resetCursor()
    return nodes(SourceReport({
      data,
      activeSection,
      onSectionChange(next) { activeSection = next },
      exportStatus: '',
    }))
  }

  let tree = render()
  assert.ok(tree.some((node) => node.props?.role === 'tab' && node.props?.children === 'Compare Config'))
  assert.ok(!tree.some((node) => node.props?.role === 'tab' && node.props?.children === 'Trace Packet'))
  const diffTab = tree.find((node) => node.props?.role === 'tab' && node.props?.children === 'Compare Config')
  diffTab.props.onClick()
  tree = render()
  assert.ok(tree.some((node) => node.type === 'ConfigDiffPanel'))

  activeSection = 'Interfaces & Network'
  tree = render()
  assert.ok(!tree.some(n => n.props?.role === 'tab' && n.props?.children === 'Route Lookup'))
  const routeAction = tree.find(n => n.type === 'button' && n.props?.children === 'Route Lookup') ?? tree.find(n => typeof n.props?.onOpenRouteLookup === 'function')
  assert.ok(routeAction)
  ;(routeAction.props.onOpenRouteLookup ?? routeAction.props.onClick)()
  tree = render()
  assert.ok(tree.some((node) => node.type === 'RouteLookupPanel'))
})

test('PublicExposureCard gates live exposure probe on liveDeviceAccess and SecurityAuditPanel renders unified audit sections', async () => {
  const { PublicExposureCard, SecurityAuditPanel } = await vite.load('/src/features/report/SecurityAuditPanel.tsx')
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')

  const renderExposure = (liveDeviceAccess) => renderToStaticMarkup(createElement(PublicExposureCard, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    audit: SAMPLE_AUDIT,
    liveDeviceAccess,
  }))

  const publicExposureHtml = renderExposure(false)
  assert.ok(publicExposureHtml.includes('Public Management Exposure (1)'))
  assert.match(publicExposureHtml, /class="report-table-wrap"><table class="report-table">/)
  assert.match(publicExposureHtml, /<th scope="col">Interface/)
  assert.ok(publicExposureHtml.includes('do not confirm Internet reachability'))
  assert.ok(!publicExposureHtml.includes('Verify Live Reachability'))
  assert.ok(publicExposureHtml.includes('local/desktop mode only'))
  assert.ok(renderExposure(true).includes('Verify Live Reachability'))

  const clearExposureHtml = renderToStaticMarkup(createElement(PublicExposureCard, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    audit: { ...SAMPLE_AUDIT, exposure: [] },
    liveDeviceAccess: false,
  }))
  assert.ok(clearExposureHtml.includes('Public Management Exposure (0)'))
  assert.ok(clearExposureHtml.includes('fw-card fw-overview-exposure fw-overview-status-strip'))
  assert.ok(!clearExposureHtml.includes('Clear'))

  const auditHtml = renderToStaticMarkup(createElement(SecurityAuditPanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
    liveDeviceAccess: false,
    initialAudit: SAMPLE_AUDIT,
  }))

  assert.ok(!auditHtml.includes('Download Audit Report'))
  assert.ok(!auditHtml.includes('id="fg_lifecycle_card"'))
  assert.ok(!auditHtml.includes('Public Management Exposure'))
  assert.ok(!auditHtml.includes('Connectivity &amp; Storage Posture'))
  assert.ok(!auditHtml.includes('🩺'))
  assert.ok(!auditHtml.includes('📜'))
  assert.ok(!auditHtml.includes('🧹'))
  assert.ok(!auditHtml.includes('audit-summary-strip'))
  assert.ok(auditHtml.includes('Findings (1)'))
  assert.ok(auditHtml.includes('Certificates (2)'))
  assert.ok(auditHtml.includes('Rule Hygiene'))
  assert.ok(auditHtml.includes('R10 WAN'))
  assert.ok(!auditHtml.includes('vpn.example.test'), 'Inactive certificate table is not mounted')
  assert.equal((auditHtml.match(/<table /g) ?? []).length, 1)
  assert.ok(auditHtml.includes('1 of 1 rows'))
  assert.ok(auditHtml.includes('Resize Finding column'))
  assert.ok(auditHtml.includes('View details for Overly Permissive ANY-ANY Allow Rules'))

  const populatedHygieneAudit = {
    ...SAMPLE_AUDIT,
    hygiene: {
      unused_objects: [
        { category: 'Address', name: 'old_host', scope: 'root', value: '10.0.0.5/32' },
        { category: 'Service', name: 'old_port', scope: 'root', value: 'tcp/8088' },
      ],
      hygiene_issues: [
        { severity: 'Medium', tone: 'warn', finding: 'Broad Any/All Rule', target: 'R42', details: 'Allows all services' },
      ],
      counts: { unused: 2, disabled: 1, broad: 1, extra: 0 },
      cleanup_cli: 'config firewall address\n  delete "old_host"\nend',
    },
  }
  // Exercise real panel state changes with the existing hook harness, while
  // rendering its shared controls via the normal Vite SSR modules.
  const { hooks: auditHooks, resetCursor: resetAuditCursor } = createHookHarness()
  const { SecurityAuditPanel: StatefulAuditPanel } = loadCjs('../src/features/report/SecurityAuditPanel.tsx', {
    react: auditHooks,
    'react/jsx-runtime': jsxRuntime,
    '../source/sourceApi': {},
    './presentation/columns': presentation,
    './presentation/securityAudit': await vite.load('/src/features/report/presentation/securityAudit.ts'),
    './components/PublicExposureCard': { PublicExposureCard },
    './AuditRecordTable': await vite.load('/src/features/report/AuditRecordTable.tsx'),
    '../../components/common/ErrorBanner': await vite.load('/src/components/common/ErrorBanner.tsx'),
    '../../components/common/LoadingState': await vite.load('/src/components/common/LoadingState.tsx'),
    '../../components/templates/TabBar': await vite.load('/src/components/templates/TabBar.tsx'),
    '../../components/templates/FilterToolbar': await vite.load('/src/components/templates/FilterToolbar.tsx'),
    '../../components/templates/ToolbarDisclosure': await vite.load('/src/components/templates/ToolbarDisclosure.tsx'),
  })
  const auditProps = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, initialAudit: populatedHygieneAudit }
  function renderAuditTree() {
    resetAuditCursor()
    return StatefulAuditPanel(auditProps)
  }
  const control = (tree, ariaLabel) => nodes(tree).find(node => node.props?.ariaLabel === ariaLabel)
  const search = (tree, placeholder) => nodes(tree).find(node => node.props?.placeholder === placeholder)
  let auditTree = renderAuditTree()
  control(auditTree, 'Security Audit subsections').props.onChange('certificates')
  auditTree = renderAuditTree()
  let certHtml = renderToStaticMarkup(auditTree)
  assert.ok(certHtml.includes('Flagged (1)'))
  assert.ok(certHtml.includes('vpn.example.test'))
  assert.ok(!certHtml.includes('valid.example.test'))
  assert.ok(certHtml.includes('1 of 2 rows'))
  assert.ok(certHtml.includes('Resize Name column'))
  assert.equal((certHtml.match(/<table /g) ?? []).length, 1)
  control(auditTree, 'Certificate view').props.onChange('all')
  auditTree = renderAuditTree()
  search(auditTree, 'Filter certs by name, CN, SAN, or issuer…').props.onQueryChange('valid')
  auditTree = renderAuditTree()
  control(auditTree, 'Security Audit subsections').props.onChange('hygiene')
  auditTree = renderAuditTree()
  const hygieneHtml = renderToStaticMarkup(auditTree)
  assert.ok(!hygieneHtml.includes('audit-summary-strip'))
  assert.ok(!hygieneHtml.includes('audit-collapsible'))
  assert.ok(hygieneHtml.includes('Allows all services'))
  assert.ok(hygieneHtml.includes('Resize Target column'))
  assert.ok(hygieneHtml.includes('Hygiene Issues (1)'))
  assert.ok(hygieneHtml.includes('Unused Objects (2)'))
  assert.ok(hygieneHtml.includes('Cleanup CLI'))
  assert.ok(hygieneHtml.includes('Filter hygiene issues'))
  assert.equal((hygieneHtml.match(/<table /g) ?? []).length, 1)
  control(auditTree, 'Rule hygiene views').props.onChange('unused')
  auditTree = renderAuditTree()
  const unusedHtml = renderToStaticMarkup(auditTree)
  assert.ok(unusedHtml.includes('old_host'))
  for (const column of ['Category', 'Name', 'Scope', 'Value']) assert.ok(unusedHtml.includes(`Resize ${column} column`))
  assert.ok(unusedHtml.includes('min-width:900px'))
  assert.ok(unusedHtml.includes('2 of 2 rows'))
  control(auditTree, 'Rule hygiene views').props.onChange('cli')
  auditTree = renderAuditTree()
  const cliHtml = renderToStaticMarkup(auditTree)
  assert.ok(cliHtml.includes('Draft FortiOS Cleanup CLI'))
  assert.ok(cliHtml.includes('Copy CLI'))
  assert.equal((cliHtml.match(/<table /g) ?? []).length, 0)
  control(auditTree, 'Security Audit subsections').props.onChange('certificates')
  auditTree = renderAuditTree()
  certHtml = renderToStaticMarkup(auditTree)
  assert.ok(certHtml.includes('valid.example.test'))
  assert.ok(!certHtml.includes('vpn.example.test'), 'Certificate search state survives subsection switches')

  const fgHtml = renderToStaticMarkup(createElement(SourceReport, reportProps('fortigate')))
  const asaHtml = renderToStaticMarkup(createElement(SourceReport, reportProps('cisco_asa')))
  assert.ok(!fgHtml.includes('Security &amp; Health →'))
  assert.ok(!asaHtml.includes('Security &amp; Health →'))
  assert.ok(!asaHtml.includes('report-tab-Security%20Audit'))

  // Verify Overview mounts LifecycleCard & PublicExposureCard (without Validation card),
  // Security Audit mounts SecurityAuditPanel directly, and Diagnostics & Coverage mounts Config Findings
  const { hooks, resetCursor } = createHookHarness()
  const modExports = loadSourceReport(hooks, {
    overrides: {
      '../source/sourceApi': { fetchSecurityAudit: async () => SAMPLE_AUDIT },
      './ExcelExportControls': { ExcelExportControls: 'ExcelExportControls' },
      './LifecycleCard': { LifecycleCard: 'LifecycleCard' },
    },
  })
  const baseProps = reportProps('fortigate')
  const fgData = {
    ...baseProps.data,
    summary: { ...baseProps.data.summary, lifecycle: SAMPLE_LIFECYCLE },
    sections: {
      ...baseProps.data.sections,
      validation: [{ severity: 'warning', domain: 'policy', object_name: '1', message: 'Disabled policy' }],
    },
  }
  let activeSection = 'Overview'
  const renderTree = () => {
    resetCursor()
    return nodes(modExports.SourceReport({
      ...baseProps,
      data: fgData,
      activeSection,
      onSectionChange(next) { activeSection = next },
    }))
  }
  let tree = renderTree()
  const lifecycleNode = tree.find((n) => n.type === 'LifecycleCard')
  assert.ok(lifecycleNode, 'Overview renders LifecycleCard')
  assert.equal(lifecycleNode.props.lifecycle, SAMPLE_LIFECYCLE)
  assert.equal(lifecycleNode.props.overview, true)
  assert.ok(tree.some((n) => n.type === 'PublicExposureCard'), 'Overview renders PublicExposureCard')
  assert.equal(tree.some((n) => n.props?.children === 'Review findings →'), false, 'Overview must not render Validation card')

  activeSection = 'Security Audit'
  tree = renderTree()
  assert.equal(tree.some((n) => n.props?.role === 'tab' && String(n.props?.children ?? '').includes('Validation Findings')), false)
  const panelNode = tree.find((n) => n.type === 'SecurityAuditPanel')
  assert.ok(panelNode, 'SecurityAuditPanel is mounted directly on Security Audit')
  assert.equal(panelNode.props.lifecycle, undefined)

  activeSection = 'Diagnostics & Coverage'
  tree = renderTree()
  const warningsTab = tree.find((n) => n.props?.role === 'tab' && String(n.props?.children ?? '').includes('Config Findings'))
  assert.ok(warningsTab, 'Diagnostics & Coverage includes Config Findings tab')
})

test('LifecycleCard renders initial snapshot card and badge cleanly via SSR', async () => {
  const { LifecycleCard } = await vite.load('/src/features/report/LifecycleCard.tsx')
  assert.equal(isLifecycleCardData(SAMPLE_LIFECYCLE), true)
  assert.equal(isLifecycleCardData(null), false)

  const html = renderToStaticMarkup(createElement(LifecycleCard, { lifecycle: SAMPLE_LIFECYCLE }))
  assert.ok(html.includes('id="fg_lifecycle_card"'))
  assert.ok(html.includes('id="fg_lifecycle_badge"'))
  assert.ok(html.includes('inventory-tone-neutral'))
  assert.ok(!html.includes('fw-badge-allow'))
  assert.ok(html.includes('FortiGate-60F'))
  assert.ok(html.includes('Fetching live data…'))

  const overviewHtml = renderToStaticMarkup(createElement(LifecycleCard, { lifecycle: SAMPLE_LIFECYCLE, overview: true }))
  assert.ok(overviewHtml.includes('Current Version'))
  assert.ok(overviewHtml.includes('Latest in Branch'))
  assert.ok(overviewHtml.includes('Branch EOS'))
  assert.ok(overviewHtml.includes('2026-09-30'))
  assert.ok(overviewHtml.includes('Hardware EOS'))
  assert.ok(!overviewHtml.includes('Hardware Model'))
  assert.ok(!overviewHtml.includes('Fetching live data'))

  const vendorRows = [
    {
      vendor: 'palo_alto',
      rows: [
        { label: 'Current PAN-OS', value: '10.2.12-h2' },
        { label: 'Latest Patch in Branch', value: '10.2.12-h5 (Upgrade Available)' },
        { label: 'Branch End of Life (EOL)', value: '2027-01-31' },
        { label: 'Hardware End-of-Life', value: '2028-05-01' },
      ],
      supportEnd: '2027-01-31',
    },
    {
      vendor: 'cisco_asa',
      rows: [
        { label: 'Current ASA Software', value: '9.18(4)20 (Branch 9.18)' },
        { label: 'Latest Release in Branch', value: '9.18(4)47 (Upgrade Available)' },
        { label: 'Branch End of Life (EOL)', value: '2029-01-31' },
      ],
      supportEnd: '2029-01-31',
    },
  ]
  for (const [index, vendor] of vendorRows.entries()) {
    const vendorHtml = renderToStaticMarkup(createElement(LifecycleCard, {
      lifecycle: { ...SAMPLE_LIFECYCLE, ...vendor, id: `lifecycle-${index}` },
      overview: true,
    }))
    assert.ok(vendorHtml.includes('Current Version'))
    assert.ok(vendorHtml.includes('Latest in Branch'))
    assert.ok(vendorHtml.includes('Branch EOS'))
    assert.ok(vendorHtml.includes(vendor.supportEnd))
  }
})

test('LifecycleCard refreshes from /api/lifecycle when needs_live_refresh is true and keeps snapshot on failure', async () => {
  function runEffectCase({ fetchImpl, initialCard }) {
    const { hooks, slots, resetCursor, flushEffects } = createHookHarness()
    const modExports = loadCjs('../src/features/report/LifecycleCard.tsx', {
      react: hooks,
      'react/jsx-runtime': jsxRuntime,
      '../source/sourceApi': { fetchLifecycleStatus: fetchImpl },
      '../../components/common/KeyValueGrid': { KeyValueGrid: 'KeyValueGrid' },
    })
    const render = () => {
      resetCursor()
      return modExports.LifecycleCard({ lifecycle: initialCard })
    }
    render()
    const cleanups = flushEffects()
    return {
      render,
      cleanups,
      getCard: () => (slots[0]?.forLifecycle === initialCard ? slots[0].card : initialCard),
    }
  }

  // Case 1: Live refresh succeeds and updates card in place
  const liveCard = {
    ...SAMPLE_LIFECYCLE,
    needs_live_refresh: false,
    subtitle: 'Model & FortiOS branch support status · Source: Live (endoflife.date + Fortinet RSS)',
    badge: { id: 'fg_lifecycle_badge', text: 'Patch Available (7.4.99)', variant: 'warn' },
  }
  const calls = []
  const okCase = runEffectCase({
    initialCard: SAMPLE_LIFECYCLE,
    fetchImpl: async (params) => {
      calls.push(params)
      return liveCard
    },
  })
  await new Promise((r) => setTimeout(r, 0))
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], SAMPLE_LIFECYCLE.refresh_params)
  assert.equal(okCase.getCard().badge.text, 'Patch Available (7.4.99)')
  assert.equal(okCase.getCard().needs_live_refresh, false)

  // Case 2: Live refresh fails -> keeps offline snapshot rows and updates subtitle cleanly
  const failCase = runEffectCase({
    initialCard: SAMPLE_LIFECYCLE,
    fetchImpl: async () => {
      throw new Error('offline')
    },
  })
  await new Promise((r) => setTimeout(r, 0))
  assert.equal(failCase.getCard().badge.text, 'Lifecycle OK · Up to Date')
  assert.equal(failCase.getCard().needs_live_refresh, false)
  assert.ok(!failCase.getCard().subtitle.includes('Fetching live data'))
  assert.ok(failCase.getCard().subtitle.includes('Offline snapshot (2026-11-24)'))

  // Case 3: needs_live_refresh=false skips network fetch
  const skippedCalls = []
  runEffectCase({
    initialCard: { ...SAMPLE_LIFECYCLE, needs_live_refresh: false },
    fetchImpl: async (params) => {
      skippedCalls.push(params)
      return liveCard
    },
  })
  await new Promise((r) => setTimeout(r, 0))
  assert.equal(skippedCalls.length, 0)
})

test('VPN inspector subsection and labels integrate cleanly in reportPresentation and VpnInspectorView', async () => {
  const { VpnInspectorView } = await vite.load('/src/features/report/VpnInspectorView.tsx')
  const { WhereUsedPanel } = await vite.load('/src/features/report/WhereUsedPanel.tsx')

  assert.equal(fieldLabel('vpn_inspector'), 'Site-to-Site Inspector')
  const sections = reportSections({
    vpn_inspector: [
      {
        health: 'warning',
        name: 'vpn-hq',
        vdom: 'root',
        remote_gateway: '198.51.100.1',
        ike_version: '2',
        tunnel_interface: 'vpn-hq',
        zones: ['VPN-ZONE'],
        phase2_count: 1,
        route_count: 1,
        policy_count: 2,
        finding_count: 2,
        phase1: { ike_version: '2', proposal: ['aes256-sha256'], dh_groups: [14] },
        phase2: [{ name: 'p2', local_selector: '10.10.1.0/24', remote_selector: '172.16.50.0/24' }],
        binding: { tunnel_interface: 'vpn-hq', zones: ['VPN-ZONE'], virtual_router: 'VDOM root' },
        routes: [{ route_id: 1, destination: '172.16.50.0/24', device: 'vpn-hq' }],
        policies: [
          { policy_id: 10, name: 'Allow-VPN', action: 'accept', nat: 'enable', status: 'enable' },
          { policy_id: 11, name: 'Allow-VPN-2', action: 'accept', nat: 'disable', status: 'enable' },
        ],
        findings: [
          { severity: 'warning', code: 'ACCIDENTAL_NAT', message: 'NAT enabled on policy 10' },
          { severity: 'warning', code: 'ACCIDENTAL_NAT', message: 'NAT enabled on policy 11' },
        ],
      },
      {
        health: 'healthy',
        name: 'vpn-branch',
        vdom: 'root',
        remote_gateway: '198.51.100.2',
        ike_version: '2',
        tunnel_interface: 'vpn-branch',
        zones: ['VPN-ZONE'],
        phase2_count: 1,
        route_count: 0,
        policy_count: 0,
        finding_count: 0,
      },
    ],
    vpn_tunnels: [{ name: 'vpn-hq' }],
  })
  const vpnGroup = sections.find((item) => item.label === 'VPN')
  assert.ok(vpnGroup)
  assert.equal(vpnGroup.subsections[0].key, 'vpn_inspector')

  const tableHtml = renderToStaticMarkup(createElement(VpnInspectorView, {
    rows: vpnGroup.subsections[0].rows,
    vendor: 'fortigate',
  }))
  assert.ok(tableHtml.includes('vpn-hq'))
  assert.ok(!tableHtml.includes('fw-vpn-health-dot'))
  assert.match(tableHtml, /inventory-tone-warn[^>]*>Warning</)
  assert.match(tableHtml, /inventory-tone-allow[^>]*>Healthy</)
  assert.ok(!tableHtml.includes('>WARNING<'))
  assert.ok(!tableHtml.includes('fw-badge'), 'VPN inventory uses consistent health text without pills')
  assert.ok(!tableHtml.includes('fw-vpn-drawer'), 'Drawer stays closed until a tunnel is selected')

  const drawerHtml = renderToStaticMarkup(createElement(VpnInspectorView, {
    rows: vpnGroup.subsections[0].rows,
    vendor: 'fortigate',
    initialSelectedName: 'vpn-hq',
  }))
  assert.ok(drawerHtml.includes('fw-vpn-drawer'))
  assert.ok(drawerHtml.includes('Accidental NAT detected on 2 referencing policies'))
  assert.match(drawerHtml, /Phase 1[^<]*(?:Selectors|Phase 2)/)
  assert.match(drawerHtml, /Interface &amp; Routing/)
  assert.match(drawerHtml, /Firewall Policies/)

  const searchHtml = renderToStaticMarkup(createElement(WhereUsedPanel, {
    vendor: 'fortigate',
    sourceEvidence: { vendor: 'fortigate', source_text: '' },
  }))
  assert.ok(searchHtml.includes('Global IP / Object'))
})


test('AuditRecordTable opens an inspector with full untruncated evidence', async () => {
  const harness = createHookHarness()
  const { AuditRecordTable } = loadCjs('../src/features/report/AuditRecordTable.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/DataTable': await vite.load('/src/components/common/DataTable.tsx'),
    '../../components/common/useInspectorDialog': await vite.load('/src/components/common/useInspectorDialog.ts'),
  })
  const evidence = 'Full evidence: ' + 'configuration context and reference details; '.repeat(30)
  const rows = [{ name: 'record', details: evidence }]
  const columns = [{ key: 'name', label: 'Name', widthPx: 280 }, { key: 'details', label: 'Details', widthPx: 360 }]
  const props = { rows, columns, identityKey: 'name', ariaLabel: 'Audit records', totalCount: 1 }
  harness.resetCursor()
  const tree = AuditRecordTable(props)
  const table = nodes(tree).find(node => node.props?.resizable === true)
  assert.ok(table)
  table.props.onRowClick(rows[0], 0)
  harness.resetCursor()
  const html = renderToStaticMarkup(AuditRecordTable(props))
  assert.match(html, /<dialog/)
  assert.ok(html.includes('Close details'))
  assert.ok(html.includes(evidence))
})


test('public exposure independently distinguishes pending, failure, and completed zero findings', async () => {
  const { PublicExposureCard } = await vite.load('/src/features/report/components/PublicExposureCard.tsx')
  const props = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' } }
  const pending = renderToStaticMarkup(createElement(PublicExposureCard, { ...props, loading: true }))
  assert.ok(pending.includes('Checking configuration exposure'))
  assert.ok(!pending.includes('Exposure (0)'))
  assert.ok(!pending.includes('Run Security Audit'))
  const failed = renderToStaticMarkup(createElement(PublicExposureCard, { ...props, error: 'Request failed', onRetry() {} }))
  assert.ok(failed.includes('Exposure assessment unavailable'))
  assert.ok(failed.includes('Retry assessment'))
  assert.ok(!failed.includes('Exposure (0)'))
  const clear = renderToStaticMarkup(createElement(PublicExposureCard, { ...props, exposure: [] }))
  assert.ok(clear.includes('Exposure (0)'))
  const findings = renderToStaticMarkup(createElement(PublicExposureCard, { ...props, exposure: SAMPLE_AUDIT.exposure }))
  assert.ok(findings.includes('Exposure (1)'))
  assert.ok(findings.includes('do not confirm Internet reachability'))
})

test('overview summary requests assessment without running the full security audit', async () => {
  const harness = createHookHarness()
  let overviewCalls = 0
  let auditCalls = 0
  const assessment = { exposure: SAMPLE_AUDIT.exposure, posture: SAMPLE_AUDIT.posture }
  const { useReportSections } = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/sourceApi': {
      getEvidenceIdentity: () => 'source-1',
      fetchOverviewAssessment: async () => { overviewCalls++; return assessment },
      fetchSecurityAudit: async () => { auditCalls++; return SAMPLE_AUDIT },
    },
    '../presentation/sectionGrouping': { reportSections: () => [], normalizeSectionRows: (_key, rows) => rows },
    '../presentation/systemOverview': { isLifecycleCardData: () => false },
    '../reportFormatting': { asRecord: x => x ?? {}, asRows: x => Array.isArray(x) ? x : [] },
    '../types': {},
  })
  const data = { vendor: 'fortigate', source_digest: 'digest', source_evidence: { vendor: 'fortigate', source_text: '' }, sections: {}, summary: {} }
  const render = (section = 'Overview', tab = 'summary') => {
    harness.resetCursor()
    return useReportSections(data, section, tab)
  }
  assert.equal(render('Overview', 'packet_trace').overviewLoading, false)
  harness.flushEffects()
  assert.equal(overviewCalls, 0)
  assert.equal(render().overviewLoading, true)
  harness.flushEffects()
  await Promise.resolve()
  let result = render()
  assert.deepEqual(result.overviewData, assessment)
  assert.equal(result.overviewLoading, false)
  assert.equal(overviewCalls, 1)
  assert.equal(auditCalls, 0)
  harness.flushEffects()
  render('Security Audit')
  harness.flushEffects()
  await Promise.resolve()
  result = render('Security Audit')
  assert.equal(auditCalls, 1)
  assert.deepEqual(result.auditData, SAMPLE_AUDIT)
  render()
  harness.flushEffects()
  assert.equal(overviewCalls, 1)
})


test('SSL-to-IPsec configuration regenerates the draft and invalidates stale output', async () => {
  const harness = createHookHarness()
  const model = await vite.load('/src/features/report/presentation/sslToIpsecWorkspace.ts')
  const requests = []
  const { SslToIpsecPanel } = loadCjs('../src/features/report/SslToIpsecPanel.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../source/sourceApi': { fetchSslToIpsec: async (_vendor, _source, _vdom, options) => {
      requests.push(options)
      return { ...SAMPLE_SSL_TO_IPSEC, target_settings: { tunnel_name: options.tunnel_name ?? 'RA-IPSec-IKEv2' }, cli_draft: 'new draft' }
    } },
    '../../platform/desktop/files': {},
    './presentation/columns': {},
    './reportFormatting': { interfaceDisabledCell: () => false, policyActionTone: () => 'allow' },
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../components/common/PropertyTable': { PropertyTable: 'PropertyTable' },
    '../../components/common/DataTable': { DataTable: 'DataTable' },
    '../../components/common/CliDraftViewer': { CliDraftViewer: 'CliDraftViewer' },
    '../../components/templates/TabBar': { TabBar: 'TabBar' },
    './presentation/sslToIpsecWorkspace': model,
  })
  const props = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, initialData: SAMPLE_SSL_TO_IPSEC }
  const render = () => { harness.resetCursor(); return nodes(SslToIpsecPanel(props)) }
  const tab = tree => tree.find(node => node.type === 'TabBar' && node.props.ariaLabel === 'SSL-to-IPsec views')
  let tree = render()
  assert.equal(tab(tree).props.activeId, 'configure')
  assert.ok(!tree.some(node => node.type === 'CliDraftViewer'))
  await tree.find(node => node.type === 'button' && node.props.children === 'Preview migration').props.onClick()
  await Promise.resolve()
  tree = render()
  assert.equal(tab(tree).props.activeId, 'output')
  assert.equal(tree.find(node => node.type === 'CliDraftViewer').props.text, 'new draft')
  assert.deepEqual(requests[0].policy_ids, ['10'])
  tab(tree).props.onChange('configure')
  tree = render()
  assert.ok(!tree.some(node => node.type === 'CliDraftViewer'))
  assert.equal(requests.length, 1)
})


test('packet trace presents Local-In as a local destination and preserves complete stage evidence', async () => {
  const { PacketTraceResult } = await vite.load('/src/features/report/components/PacketTraceResult.tsx')
  const result = {
    vendor: 'fortigate', valid: true, verdict: 'LOCAL-IN', src: '192.0.2.10', dst: '192.0.2.1:443',
    ingress: 'lan', egress: 'mgmt (Local-In)', policy: 'HTTPS configured; access unverified',
    nat: 'None', return_path: 'Configured reverse route; unverified',
    warnings: ['Learned routes are unavailable in this backup.'],
    steps: [{ step: '1', stage: 'Local-In (To Firewall)', outcome: 'Long outcome that must remain readable in full', details: 'Complete configured access evidence.', tone: 'warn' }],
  }
  const html = renderToStaticMarkup(createElement(PacketTraceResult, {
    result, sections: { interfaces: [{ name: 'mgmt' }, { name: 'lan' }] },
  }))
  assert.match(html, /Local-In — access unverified/)
  assert.match(html, /Local destination interface/)
  assert.doesNotMatch(html, /Egress candidate/)
  assert.match(html, /Long outcome that must remain readable in full/)
  assert.match(html, /Complete configured access evidence/)
  assert.match(html, /Learned routes are unavailable/)
  assert.match(html, /View interface/)
  assert.equal((html.match(/<tbody>/g) ?? []).length, 1)
})

test('packet trace presentation distinguishes deny, unresolved and L2 results without inventing stages', async () => {
  const { packetTracePresentation, packetTraceInspectorTargets } = await vite.load('/src/features/report/presentation/packetTraceResult.ts')
  const base = { vendor: 'fortigate', valid: true }
  assert.equal(packetTracePresentation({ ...base, verdict: 'DENY', egress: 'mgmt (Local-In)' }).title, 'Local-In — denied by modeled configuration')
  assert.equal(packetTracePresentation({ ...base, verdict: 'INDETERMINATE', egress: 'mgmt (Local-In)' }).local, true)
  assert.equal(packetTracePresentation({ ...base, verdict: 'DROP', egress: 'No Route' }).title, 'No configured route found')
  assert.equal(packetTracePresentation({ ...base, verdict: 'L2 DIRECT' }).l2, true)
  assert.equal(packetTracePresentation({ ...base, verdict: 'ALLOW' }).tone, 'allow')
  const trace = { ...base, verdict: 'ALLOW', policy: '#10 — Allow LAN (accept)', ingress: 'lan', egress: 'wan1' }
  const sections = { policies: [{ policy_id: 10, name: 'Allow LAN', vdom: 'root' }, { policy_id: 10, name: 'Allow LAN', vdom: 'corp' }], interfaces: [{ name: 'lan', vdom: 'root' }] }
  assert.equal(packetTraceInspectorTargets(trace, sections).policy, undefined)
  assert.equal(packetTraceInspectorTargets(trace, sections, 'root').policy.row.vdom, 'root')
  assert.equal(packetTraceInspectorTargets(trace, sections, 'corp').ingress, undefined)
  assert.equal(packetTraceInspectorTargets({ ...trace, policy: '#10 — Different (accept)' }, sections, 'root').policy, undefined)
  assert.equal(packetTraceInspectorTargets(trace, {}).policy, undefined)
})


test('packet trace requests return-path evaluation without a checkbox', async () => {
  const harness = createHookHarness()
  const requests = []
  const { PacketTracePanel } = loadCjs('../src/features/report/PacketTracePanel.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    './components/PacketTraceResult': { PacketTraceResult: 'PacketTraceResult' },
    '../../components/templates': { ToolRunnerTemplate: 'ToolRunnerTemplate' },
    '../source/sourceApi': { runPacketTrace: async (_vendor, _source, request) => {
      requests.push(request)
      return { vendor: 'fortigate', valid: true, verdict: 'INDETERMINATE' }
    } },
    './simulatorOptions': { extractSimulatorOptions: () => ({ vdoms: ['root'], interfaces: ['wan1'], virtualRouters: [] }), extractTraceIngressOptions: () => [{ name: 'wan1', disabled: false, verified: true }] },
  })
  const props = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, sections: {} }
  const render = () => { harness.resetCursor(); return PacketTracePanel(props) }
  let tree = nodes(render().props.inputPanel)
  tree.find(node => node.props?.placeholder === 'e.g. 10.10.10.25').props.onChange({ target: { value: '192.0.2.10' } })
  tree.find(node => node.props?.placeholder === 'e.g. 8.8.8.8').props.onChange({ target: { value: '198.51.100.1' } })
  tree = nodes(render().props.inputPanel)
  assert.ok(!tree.some(node => node.props?.type === 'checkbox'))
  await tree.find(node => node.type === 'form').props.onSubmit({ preventDefault() {} })
  assert.equal(requests.length, 1)
  assert.equal(requests[0].check_return, true)
})


test('packet trace options reflect backend eligibility and VDOM scope', async () => {
  const { extractTraceIngressOptions } = await vite.load('/src/features/report/simulatorOptions.ts')
  const sections = { interfaces: [
    { name: 'PPPoE_V621', vdom: 'root', trace_ingress: { eligible: false, reason: 'Parent wan1 unavailable: Administratively disabled' } },
    { name: 'PPPoE_V500', vdom: 'root', trace_ingress: { eligible: true } },
    { name: 'duplicate', vdom: 'root', trace_ingress: { eligible: true } },
    { name: 'duplicate', vdom: 'tenant', trace_ingress: { eligible: true } },
    { name: 'zone', type: 'zone' },
    { name: 'legacy', vdom: 'root' },
  ] }
  const all = extractTraceIngressOptions(sections)
  assert.equal(all.find(row => row.name === 'duplicate').disabled, true)
  assert.equal(all.find(row => row.name === 'PPPoE_V621').disabled, true)
  assert.match(all.find(row => row.name === 'PPPoE_V621').reason, /Parent wan1/)
  assert.equal(all.find(row => row.name === 'legacy').verified, false)
  assert.equal(all.some(row => row.name === 'zone'), false)
  const tenant = extractTraceIngressOptions(sections, 'tenant')
  assert.deepEqual(tenant.map(row => row.name), ['duplicate'])
  assert.equal(tenant[0].disabled, false)
  const { PacketTracePanel } = await vite.load('/src/features/report/PacketTracePanel.tsx')
  const html = renderToStaticMarkup(createElement(PacketTracePanel, { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, sections }))
  assert.match(html, /<option[^>]*disabled[^>]*>PPPoE_V621/)
  assert.match(html, /Unavailable interfaces/)
})
