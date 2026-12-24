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

import { SAMPLE_PM, SAMPLE_SSL_TO_IPSEC, SAMPLE_AUDIT, SAMPLE_LIFECYCLE, reportProps } from './reportPanelFixtures.mjs'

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
