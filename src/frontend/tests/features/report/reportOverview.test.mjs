import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import { activeSubsection, applianceHeroInfo, estimateColumnWidthPx, interfaceTopologyRows, interfaceTopologyViewRows, matchingSourceRows, reportSections, reportSectionRowCount, reportCounts, reportSearchText, compactValue, rowColumns, safeValue, defaultColumns, restoreColumnSelection, cellSummary, detailGroups, extendedSystemOverviewItems, findingGroups, findingGroupKey, fieldLabel, haOverviewInfo, systemOverviewItems, tableColumnLabel } from '../../../src/features/report/reportPresentation.ts'
import { createHookHarness, createSharedVite, loadSourceReport, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('configuration summary renders 8 tiles once, preserves missing and zero values, and keeps informational rows plain', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const render = (data) => renderToStaticMarkup(createElement(SourceReport, {
    data, excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  const data = { vendor: 'fortigate', summary: { objects: { policies: 1724, interfaces: 83, addresses: 6000, address_groups: 100, services: 100, service_groups: 56 }, unsupported_count: 2 }, sections: { schedules: [], nat: [{ name: 'nat1' }, { name: 'nat2' }], routes: [{ id: 1 }], vpn_tunnels: [{ name: 'vpn1' }], unresolved_references: [] } }
  const beforeData = structuredClone(data)
  const html = render(data)
  const strip = html.match(/<div class="[^"]*fw-summary-strip[^"]*"[\s\S]*?<\/section>/)[0]
  const tiles = [...strip.matchAll(/<(button|div)[^>]*class="[^"]*fw-summary-tile[^"]*"[^>]*>([\s\S]*?)<\/\1>/g)]
  const labels = ['Policies', 'Objects', 'Interfaces', 'Schedules', 'NAT', 'Routes', 'VPN', 'Unresolved Refs']
  const values = [1724, 6256, 83, 0, 2, 1, 1, 0]
  assert.equal(tiles.length, labels.length)
  tiles.forEach((tile, index) => {
    assert.ok(tile[2].includes(`>${labels[index]}<`))
    assert.ok(tile[2].includes(`>${values[index].toLocaleString()}<`))
    assert.equal(tile[1], 'button')
    assert.ok(tile[2].includes('›'))
  })
  assert.ok(html.includes('Unsupported / source-only: 2'))
  assert.ok(!html.includes('About these counts'))
  assert.ok(!strip.includes('Review findings'))
  assert.ok(!strip.includes('is-warning'))
  const missing = render({ vendor: 'fortigate' })
  const missingStrip = missing.match(/<div class="[^"]*fw-summary-strip[^"]*"[\s\S]*?<\/section>/)[0]
  assert.equal((missingStrip.match(/>—</g) ?? []).length, 8)
  assert.match(render({ vendor: 'fortigate', sections: { unresolved_references: [{ reference: 'missing' }] } }), /fw-summary-tile is-warning/)
  assert.deepEqual(data, beforeData)
  const { SourceOverview } = await vite.load('/src/features/source/SourceOverview.tsx')
  for (const count of [0, 1, 2]) {
    const sections = { validation: ['error', 'warning'].flatMap((severity) => Array.from({ length: count }, (_, index) => ({ severity, message: `${severity}-${index}` }))) }
    const label = `${count} ${count === 1 ? 'error' : 'errors'} · ${count} ${count === 1 ? 'warning' : 'warnings'}`
    const rendered = render({ vendor: 'fortigate', sections })
    assert.ok(!rendered.includes('report-validation-attention'))
    if (count > 0) {
      assert.ok(rendered.includes('Config warnings / errors'))
    }
    const overview = renderToStaticMarkup(createElement(SourceOverview, { vendor: 'fortigate', vendorName: 'FortiGate', file: null, preview: { sections } }))
    assert.ok(overview.includes(`${label}</span>`))
  }
  assert.ok(!missing.includes('report-validation-attention'))
})

test('summary buttons retain their section and subsection destinations', () => {
  const { hooks, resetCursor } = createHookHarness()
  const exports = loadSourceReport(hooks)
  const data = { sections: { policies: [{ policy_id: 1 }], addresses: [{ name: 'host' }], address_groups: [{ name: 'group' }], interfaces: [{ name: 'port1' }], schedules: [{ name: 'always' }], nat: [{ name: 'nat' }], routes: [{ id: 1 }], unresolved_references: [{ reference: 'missing' }] } }
  let activeSection = 'Overview'
  function render() {
    resetCursor()
    return nodes(exports.SourceReport({
      data,
      activeSection,
      onSectionChange(next) { activeSection = next },
      excelProfile: 'fast',
      onExcelProfileChange() { },
      exporting: false,
      exportStatus: '',
      onExport() { },
    }))
  }
  for (const [label, section, subsection] of [
    ['Policies', 'Policies & NAT', 'policies'], ['Objects', 'Objects', 'addresses'], ['Interfaces', 'Interfaces & Network', 'interfaces'],
    ['Schedules', 'Objects', 'schedules'], ['NAT', 'Policies & NAT', 'nat'], ['Routes', 'Interfaces & Network', 'routes'], ['VPN', 'VPN'], ['Unresolved Refs', 'Diagnostics & Coverage', 'unresolved_references'],
  ]) {
    const tree = render()
    tree.find((node) => node.type === 'button' && nodes(node).some((child) => child.props?.children === label)).props.onClick()
    assert.equal(activeSection, section)
    const next = render()
    assert.ok(next.some((node) => node.props.role === 'tabpanel' && node.props['aria-label'] === section))
    if (subsection) assert.ok(next.some((node) => node.props.id === `subsection-tab-${subsection}` && node.props['aria-selected']))
    activeSection = 'Overview'
  }
})

test('configured counts exclude overlapping categories and expanded rows; explicit zero stays zero', () => {
  const data = { summary: { objects: { policies: 1724, interfaces: 83, addresses: 6000, address_groups: 100, services: 100, service_groups: 56, expanded_services: 1000, all_objects: 9000 }, validation: { severity_counts: { error: 0, warning: 0 } } }, sections: { services: Array.from({ length: 400 }, () => ({})), validation: [{ severity: 'error' }, { severity: 'warning' }] } }
  assert.deepEqual(reportCounts(data), { policies: 1724, interfaces: 83, objects: 6256, errors: 0, warnings: 0 })
  assert.equal(reportCounts({ summary: { objects: { addresses: 0, address_groups: 0, services: 0, service_groups: 0 } } }).objects, 0)
  assert.equal(reportCounts({}).objects, null)
  assert.equal(reportCounts({ sections: { validation: [{ severity: 'error' }, { severity: 'warning' }, { severity: 'info' }] } }).warnings, 1)
})

test('systemOverviewItems extracts FortiGate, PAN-OS, and missing system metadata without guessing', () => {
  const fortigateData = {
    vendor: 'fortigate',
    summary: {
      source_metadata: {
        fortios_version: '7.2.13',
        serial_number: 'FG100E4Q17003638',
      },
    },
    sections: {
      system_global: [{ hostname: 'myinfuatforti1' }],
      system_dns: [{ primary: '1.1.1.1', secondary: '8.8.8.8' }],
      interfaces: [
        { name: 'port1', role: 'lan', ip: '192.168.1.99 255.255.255.0', status: 'up' },
        { name: 'wan1', role: 'wan', ip: '103.230.127.147 255.255.255.0', status: 'up' },
      ],
    },
  }
  assert.deepEqual(systemOverviewItems(fortigateData), [
    { label: 'Hostname', value: 'myinfuatforti1' },
    { label: 'WAN IP / Netmask', value: '103.230.127.147/255.255.255.0', detail: 'Interface: wan1' },
    { label: 'Primary DNS', value: '1.1.1.1', detail: 'Secondary: 8.8.8.8' },
    { label: 'Serial Number', value: 'FG100E4Q17003638' },
    { label: 'Firmware Version', value: '7.2.13' },
  ])

  const multiWanFallback = {
    vendor: 'fortigate',
    sections: {
      interfaces: [
        { name: 'wan1', ip: '0.0.0.0 0.0.0.0', status: 'down' },
        { name: 'wan2', ip: 'ource static any any destination static |103.230.127.57 |192.168.166.223', status: 'up' },
      ],
    },
  }
  assert.equal(systemOverviewItems(multiWanFallback)[1].value, '103.230.127.57, 192.168.166.223')

  const panosData = {
    vendor: 'palo_alto',
    hostname: 'pa-edge',
    source_version: '11.1.0',
    scopes: [{ device_serial: '007200001234' }],
    sections: {
      system_settings: [{
        hostname: 'pa-edge',
        ip_address: '198.51.100.10',
        netmask: '255.255.255.0',
        dns_setting: { servers: { primary: '9.9.9.9', secondary: '1.0.0.1' } },
      }],
    },
  }
  assert.deepEqual(systemOverviewItems(panosData), [
    { label: 'Hostname', value: 'pa-edge' },
    { label: 'WAN IP / Netmask', value: null },
    { label: 'Primary DNS', value: '9.9.9.9', detail: 'Secondary: 1.0.0.1' },
    { label: 'Serial Number', value: '007200001234' },
    { label: 'Firmware Version', value: '11.1.0' },
  ])

  assert.deepEqual(systemOverviewItems({ vendor: 'fortigate' }), [
    { label: 'Hostname', value: null },
    { label: 'WAN IP / Netmask', value: null },
    { label: 'Primary DNS', value: null },
    { label: 'Serial Number', value: null },
    { label: 'Firmware Version', value: null },
  ])
})

test('SourceReport Overview renders System Overview and HA without Validation card', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      summary: {
        source_metadata: {
          fortios_version: '7.2.13',
          serial_number: 'FG100E4Q17003638',
        },
      },
      sections: {
        system_global: [{ hostname: 'myinfuatforti1' }],
        system_dns: [{ primary: '1.1.1.1', secondary: '8.8.8.8' }],
        interfaces: [{ name: 'wan1', role: 'wan', ip: '103.230.127.147 255.255.255.0' }],
      },
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(html.includes('id="system-overview-title"'), 'Overview renders System & Network')
  assert.ok(!html.includes('fw-overview-validation-panel'), 'Overview omits Validation card')
  for (const expected of ['myinfuatforti1', '103.230.127.147/24', '1.1.1.1', '>Secondary DNS<', '8.8.8.8', '>WAN Interface<', 'FG100E4Q17003638', '7.2.13', '>Serial Number<']) {
    assert.ok(html.includes(expected), `Missing expected value: ${expected}`)
  }
  for (const dupLabel of ['>Hostname<', '>Model<', '>Firmware Version<']) {
    assert.ok(!html.includes(dupLabel), `Duplicate hero label should be omitted from System & Network list: ${dupLabel}`)
  }
  assert.ok(html.includes('fw-overview-device'), 'Overview renders Appliance Hero banner')
  assert.ok(html.includes('id="ha-overview-title"'), 'Overview renders High Availability section')

  const paHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'palo_alto',
      hostname: 'pa-edge',
      scopes: [{ device_serial: '007200001234' }],
      sections: {
        system_settings: [{ ip_address: '198.51.100.10', netmask: '255.255.255.0' }],
      },
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(paHtml.includes('>Serial Number<'), 'PAN-OS Overview renders Serial Number in System & Network')
  assert.ok(paHtml.includes('007200001234'), 'PAN-OS Overview renders serial number value')

  const asaHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'cisco_asa',
      hostname: 'asa-edge',
      source_metadata: { serial_number: 'ASA12345678' },
      sections: {},
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(asaHtml.includes('>Serial Number<'), 'Cisco ASA Overview renders Serial Number in System & Network')
  assert.ok(asaHtml.includes('ASA12345678'), 'Cisco ASA Overview renders serial number value')

  const missingSerialHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'juniper_srx',
      hostname: 'srx-edge',
      sections: {},
    },
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(missingSerialHtml.includes('>Serial Number<'), 'Vendor without serial still renders Serial Number row')
  assert.ok(missingSerialHtml.includes('—'), 'Vendor without serial renders fallback dash')
})

test('Overview renders LifecycleCard and HA details; extendedSystemOverviewItems includes posture and admin ports', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')

  const fgData = {
    vendor: 'fortigate',
    source_evidence: { vendor: 'fortigate', source_text: '' },
    summary: {
      source_metadata: { hardware_model: 'FG-60F', fortios_version: '7.4.4', serial_number: 'FGT60F123' },
      lifecycle: {
        id: 'fg_lifecycle_card',
        vendor: 'fortigate',
        title: 'Lifecycle & Firmware',
        subtitle: 'Snapshot',
        source_label: 'Offline snapshot',
        needs_live_refresh: false,
        badge: { id: 'fg_lifecycle_badge', text: 'Lifecycle OK · Up to Date', variant: 'allow' },
        rows: [{ label: 'Hardware Model', value: 'FortiGate-60F' }],
      },
    },
    sections: {
      system_global: [{ hostname: 'fg-ha', admin_port: 8080, admin_sport: 8443, admin_ssh_port: 2222 }],
      ha_config: [{ mode: 'a-p', group_name: 'PROD-HA', priority: 200, session_pickup: 'enable', hbdev: 'port7' }],
      interfaces: [{ name: 'mgmt', role: 'mgmt', ip: '192.168.10.1/24' }],
    },
  }

  const ha = haOverviewInfo(fgData)
  assert.equal(ha.enabled, true)
  assert.equal(ha.title, 'a-p Cluster')
  assert.equal(ha.items.find((i) => i.label === 'Heartbeat Interfaces').value, 'port7')

  const extItems = extendedSystemOverviewItems(fgData, {
    posture: { internet: 'Connected (Direct Public IP)', internet_sub: '0.0.0.0/0 route', disk: 'Yes (Onboard SSD)', disk_sub: 'Disk logging enabled' },
  }, fgData.summary.lifecycle)
  assert.equal(extItems.find((i) => i.label === 'Model').value, 'FortiGate-60F')
  assert.equal(extItems.find((i) => i.label === 'Admin Ports').value, 'HTTPS 8443 · SSH 2222')
  assert.equal(extItems.find((i) => i.label === 'Internet Connectivity').value, 'Connected (Direct Public IP)')
  assert.equal(extItems.find((i) => i.label === 'Local Hard Disk').value, 'Yes (Onboard SSD)')

  const html = renderToStaticMarkup(createElement(SourceReport, {
    data: fgData,
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(html.includes('id="fg_lifecycle_card"'), 'Overview renders LifecycleCard')
  assert.ok(html.includes('id="fg_lifecycle_badge"'), 'LifecycleCard renders unique lifecycle badge id')
  assert.ok(html.includes('PROD-HA'), 'Overview renders HA cluster info')
  assert.ok(!html.includes('Global IP / Object'), 'Inline Where-Used expander moved to top-right Ctrl+K modal')
})

test('reportPresentation parity: PA HA group.mode, device_setup advanced_routing, FG dedicated_to mgmt IP, and System & Logs grouping', () => {
  const paData = {
    vendor: 'palo_alto',
    source_version: '11.1.0',
    sections: {
      system_settings: [{
        hostname: 'pa-gw',
        ip_address: '10.0.0.1',
        route: { entry: { nexthop: { 'ip-address': '10.0.0.254' } } },
      }],
      device_setup_settings: [{
        advanced_routing: { enable: 'yes' },
        management: { 'enable-duplicate-mac-detect': 'yes' },
      }],
      ha_configs: [{
        enabled: 'yes',
        group: { 'group-id': '7', 'peer-ip': '169.254.1.2', mode: { 'active-active': {} } },
        interface: { ha1: { port: 'ha1-a', 'ip-address': '169.254.1.1' }, ha2: { 'ip-address': '169.254.2.1' } },
      }],
    },
  }
  const ha = haOverviewInfo(paData)
  assert.equal(ha.enabled, true)
  assert.equal(ha.title, 'Active-Active Cluster')
  assert.equal(ha.items.find((i) => i.label === 'HA2 IP').value, '169.254.2.1')

  const paExt = extendedSystemOverviewItems(paData)
  assert.equal(paExt.find((i) => i.label === 'Management Gateway').value, '10.0.0.254')
  assert.equal(paExt.find((i) => i.label === 'Advanced Routing').value, 'On')
  assert.equal(paExt.find((i) => i.label === 'Duplicate MAC Detect').value, 'Enable')

  const hero = applianceHeroInfo(paData, 'Palo Alto PAN-OS')
  assert.equal(hero.badges.length, 0)

  const fgMgmtData = {
    vendor: 'fortigate',
    sections: {
      ha_config: [{ mode: 'a-p', ha_mgmt_status: 'enable', ha_mgmt_interfaces: [{ interface: 'mgmt2' }] }],
      interfaces: [
        { name: 'mgmt1', role: 'mgmt', ip: '10.1.1.1/24', status: 'enable' },
        { name: 'mgmt2', dedicated_to: 'management', ip: '10.2.2.2/24', status: 'enable' },
      ],
    },
  }
  const fgExt = extendedSystemOverviewItems(fgMgmtData)
  assert.equal(fgExt.find((i) => i.label === 'Management IP').value, '10.2.2.2/24')

  const grouped = reportSections({
    fortianalyzer_settings: [{}],
    log_fortiguard_settings: [{}],
    system_password_policies: [{}],
    local_in_policies: [{}],
    saml_servers: [{}],
  })
  assert.equal(grouped.find((g) => g.label === 'System & Logs').subsections.length, 3)
  assert.equal(grouped.find((g) => g.label === 'Policies & NAT').subsections.length, 1)
  assert.equal(grouped.find((g) => g.label === 'Users & Auth').subsections.length, 1)
})

test('System & Logs singletons render KeyValueGrid with FortiOS decoding while multi-row sections stay tables, and many tabs wrap directly without More dropdown', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  const sysHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        system_global: [{ hostname: 'fg-edge', timezone: '57', admintimeout: 60, admin_sport: 8443 }],
        snmp_communities: [{ id: 1, vdom: 'root' }, { id: 2, vdom: 'root' }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(sysHtml.includes('fw-singleton-grid-wrap'))
  assert.ok(sysHtml.includes('Identity &amp; Locale'))
  assert.ok(sysHtml.includes('Admin Access &amp; Timeouts'))
  assert.ok(sysHtml.includes('57 — (GMT+8:00) Kuala Lumpur, Singapore'))
  assert.ok(sysHtml.includes('60 min'))
  assert.ok(!sysHtml.includes('report-table-wrap'))

  const objectsHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        addresses: [{ name: 'a1' }],
        address_groups: [{ name: 'g1' }],
        services: [{ name: 's1' }],
        service_groups: [{ name: 'sg1' }],
        schedules: [{ name: 'sch1' }],
        virtual_servers: [{ name: 'vs1' }],
        wildcard_fqdns: [{ name: 'wf1' }],
        traffic_shapers: [{ name: 'ts1' }],
      },
    },
    activeSection: 'Objects',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!objectsHtml.includes('More ('))
  assert.ok(objectsHtml.includes('Wildcard FQDNs (1)'))
  assert.ok(objectsHtml.includes('Traffic shapers (1)'))

  const threatHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        system_global: [{ hostname: 'fg-edge' }],
        system_dns: [{ primary: '1.1.1.1' }],
        system_ntp: [{ ntpsync: 'enable' }],
        ha_config: [{ mode: 'standalone' }],
        syslog_settings: [{ status: 'disable' }],
        log_settings: [{ fwpolicy_implicit_log: 'enable' }],
        log_threat_weights: [{
          vdom: 'root',
          status: null,
          blocked_connection: null,
          explicit_fields: ['web', 'application'],
          additional_settings: {},
          level: { low: 5, medium: 10, explicit_fields: ['low', 'medium'], additional_settings: {} },
          web: [{ category: 2, level: 'high', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
          application: [{ category: 6, level: 'medium', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
        }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!threatHtml.includes('More ('))
  assert.match(threatHtml, />Logging<\/button>/)
  assert.ok(!threatHtml.includes('Logging ('))

  const threatViewHtml = renderToStaticMarkup(createElement(SourceReport, {
    data: {
      vendor: 'fortigate',
      sections: {
        log_threat_weights: [{
          vdom: 'root',
          status: null,
          blocked_connection: null,
          explicit_fields: ['web'],
          additional_settings: {},
          level: { low: 5, medium: 10, explicit_fields: ['low', 'medium'], additional_settings: {} },
          web: [{ category: 2, level: 'high', explicit_fields: ['category', 'level'], additional_settings: {}, cli_vdom: 'root' }],
        }],
      },
    },
    activeSection: 'System & Logs',
    excelProfile: 'fast', onExcelProfileChange() { }, exporting: false, exportStatus: '', onExport() { },
  }))
  assert.ok(!threatViewHtml.includes('5 fields'))
  assert.ok(threatViewHtml.includes('fw-singleton-datatable-wrap'))
  assert.ok(threatViewHtml.includes('Web (1)'))
  assert.ok(threatViewHtml.includes('high'))
  assert.ok(!threatViewHtml.includes('Explicit Fields'))
  assert.ok(!threatViewHtml.includes('Additional Settings'))
})

test('singletonPropertyGroups and SingletonPropertyGrid group system_settings by domain, unpack nested tables, strip XML artifacts, and normalize disable flags', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const row = {
    hostname: 'klfo-fw',
    device: 'localhost.localdomain',
    domain: 'labuanfsa.gov.my',
    timezone: 'Asia/Kuala_Lumpur',
    name: 'system',
    type: 'static',
    ip_address: '10.1.11.16',
    netmask: '255.255.255.0',
    default_gateway: '10.1.11.15',
    permitted_ip: '10.1.2.0/24, 10.1.11.0/24',
    update_server: 'updates.paloaltonetworks.com',
    login_banner: 'LINE ONE\nLINE TWO',
    'Source inventory order': 223,
    additional_settings: {
      authentication_profile: 'Cisco_DUO_Radius',
      device_telemetry: {
        device_health_performance: 'yes',
        product_usage: 'yes',
        region: 'americas',
      },
      update_schedule: {
        anti_virus: { recurring: { hourly: { action: 'download-and-install', at: '45' } } },
        wildfire: { recurring: { every_hour: { action: 'download-and-install', at: '1' } } },
      },
    },
    service: {
      disable_http: 'yes',
      disable_https: 'no',
      disable_telnet: 'yes',
    },
    snmp_setting: {
      access_setting: {
        version: {
          v3: {
            users: {
              entry: {
                '@attributes': { name: 'zabbix' },
                view: 'zabbixviewsetup',
              },
            },
          },
        },
      },
    },
  }

  const grouped = presentation.singletonPropertyGroups(row, 'system_settings', 'panos')
  assert.deepEqual(
    grouped.groups.map((g) => g.title),
    ['Device Identity', 'Management Network', 'Updates & Services', 'Login Banner', 'Device Telemetry', 'Additional Settings', 'Service', 'SNMP Setting'],
  )
  assert.equal(grouped.metadataFields.length, 1)
  assert.equal(grouped.metadataFields[0].label, 'Source Inventory Order')

  const bannerField = grouped.groups.find((g) => g.title === 'Login Banner')?.fields[0]
  assert.equal(bannerField?.wide, true)

  const telemetryGroup = grouped.groups.find((g) => g.title === 'Device Telemetry')
  assert.ok(telemetryGroup?.fields.every((f) => !f.label.includes('Device Telemetry')))

  const updateTable = grouped.tables.find((t) => t.title === 'Update Schedule')
  assert.ok(updateTable)
  assert.deepEqual(updateTable.columns, ['component', 'configuration'])
  assert.equal(updateTable.rows.length, 2)

  const snmpField = grouped.groups.find((g) => g.title === 'SNMP Setting')?.fields[0]
  assert.ok(snmpField)
  assert.ok(!snmpField.value.includes('@Attributes'))
  assert.ok(!snmpField.value.includes('Entry:'))

  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row, subsection: 'system_settings', vendor: 'panos' }))
  assert.ok(html.includes('fw-property-row-wide'))
  assert.match(html, /<dt>HTTP<\/dt><dd[^>]*>(?:<div[^>]*>)?Disabled(?:<\/div>)?<\/dd>/)
  assert.match(html, /<dt>HTTPS<\/dt><dd[^>]*>(?:<div[^>]*>)?Enabled(?:<\/div>)?<\/dd>/)
  assert.ok(html.includes('fw-singleton-datatable-wrap'))
  assert.ok(!html.includes('fw-singleton-subtable'))
})

test('HA overview distinguishes confirmed standalone from unreported configuration', async () => {
  const { SourceReport } = await vite.load('/src/features/report/SourceReport.tsx')
  for (const [vendor, sections, expected] of [
    ['fortigate', { ha_config: [{ mode: 'standalone' }] }, 'Standalone'],
    ['palo_alto', { ha_configs: [{ enabled: 'no' }] }, 'Standalone'],
    ['fortigate', {}, 'Not reported'],
    ['palo_alto', { ha_configs: [{}] }, 'Not reported'],
  ]) {
    const data = { vendor, sections, summary: {} }
    const info = haOverviewInfo(data)
    assert.equal(info.enabled, false)
    assert.equal(info.items[0].value ?? 'Not reported', expected)
    const html = renderToStaticMarkup(createElement(SourceReport, {
      data, excelProfile: 'fast', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {},
    }))
    const panel = html.match(/<section[^>]*aria-labelledby="ha-overview-title"[\s\S]*?<\/section>/)?.[0]
    assert.ok(panel)
    assert.ok(panel.includes('fw-overview-properties'))
    assert.ok(panel.includes(expected))
    assert.ok(!panel.includes('Not Enabled'))
  }
  const enabled = haOverviewInfo({ vendor: 'palo_alto', sections: { ha_configs: [{ enabled: 'yes' }] } })
  assert.equal(enabled.enabled, true)
  assert.equal(enabled.items.find(item => item.label === 'Mode').value, null)
  assert.ok(!enabled.items.some(item => item.label === 'Local State'))
})

test('compact FortiGate singleton preserves scope and redaction and groups HA heartbeat evidence', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const settings = { vdom: 'root', sip_nat_trace: 'disable', additional_settings: { gui_dns_database: 'enable', gui_ips: 'enable', other: 'raw-value' } }
  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row: settings, subsection: 'system_settings', vendor: 'fortigate' }))
  assert.match(html, /GUI feature visibility/)
  assert.match(html, /<dt>DNS database<\/dt><dd[^>]*>(?:<div[^>]*>)?Enabled(?:<\/div>)?<\/dd>/)
  assert.match(html, /<dt>SIP NAT trace<\/dt><dd[^>]*>(?:<div[^>]*>)?Disabled(?:<\/div>)?<\/dd>/)
  assert.match(html, /raw-value/)
  const ha = presentation.singletonPropertyGroups({ object_id: 'opaque-id', vdom: 'root', hbdev: 'ha1 50 ha2 50', password_configured: false }, 'ha_config', 'fortigate')
  assert.deepEqual(ha.tables[0].rows, [{ interface: 'ha1', priority: '50' }, { interface: 'ha2', priority: '50' }])
  assert.equal(ha.metadataFields[0].value, 'opaque-id')
  const malformed = presentation.singletonPropertyGroups({ hbdev: 'ha1 ha2' }, 'ha_config', 'fortigate')
  assert.equal(malformed.tables.length, 0)
  assert.equal(malformed.groups[0].fields[0].value, 'ha1 ha2')
  const password = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row: { status: 'enable', expire_day: 45, reuse_password: '[REDACTED]', password: 'secret' }, subsection: 'system_password_policies', vendor: 'fortigate' }))
  assert.match(password, /45 days/)
  assert.match(password, /Redacted/)
  assert.doesNotMatch(password, /secret/)
})

test('System & Logs categories preserve raw keys and distinguish inventories from configuration', async () => {
  const { navigationGroups } = await vite.load('/src/features/report/securityProfiles/categories.ts')
  const { SYSTEM_LOG_CATEGORIES, isSystemInventorySection } = presentation
  const keys = ['automation_actions', 'system_global', 'system_dns', 'snmp_users', 'ha_config', 'log_settings', 'email_server_profiles', 'future_system_config']
  const groups = navigationGroups(keys, { General: 'system_dns' }, SYSTEM_LOG_CATEGORIES)
  assert.deepEqual(groups.map(group => group.label), ['General', 'HA', 'Monitoring', 'Logging', 'Automation', 'Server Profiles', 'Other'])
  assert.equal(groups[0].target, 'system_dns')
  assert.deepEqual(groups.flatMap(group => group.items).sort(), [...keys].sort())
  assert.equal(new Set(Object.values(SYSTEM_LOG_CATEGORIES).flat()).size, Object.values(SYSTEM_LOG_CATEGORIES).flat().length)
  assert.equal(isSystemInventorySection('snmp_users'), true)
  assert.equal(isSystemInventorySection('automation_actions'), true)
  assert.equal(isSystemInventorySection('system_dns'), false)
  const juniper = navigationGroups(['juniper_chassis_cluster', 'juniper_redundancy_groups'], {}, SYSTEM_LOG_CATEGORIES)
  assert.equal(juniper.length, 1)
  assert.equal(juniper[0].label, 'HA')
})

test('global singleton labels retain source values and group management properties', () => {
  const model = presentation.singletonPropertyGroups({ hostname: 'fw1', admin_sport: 8443, management_port_use_admin_sport: 'disable', admin_https_redirect: 'disable', admin_server_cert: 'self-sign' }, 'system_global', 'fortigate')
  const admin = model.groups.find(group => group.title === 'Admin Access & Timeouts')
  assert.equal(admin.fields.find(field => field.key === 'admin_sport').label, 'Admin HTTPS port')
  assert.equal(presentation.singletonDisplayValue(admin.fields.find(field => field.key === 'admin_https_redirect'), 'system_global').value, 'Disabled')
  assert.equal(admin.fields.find(field => field.key === 'management_port_use_admin_sport').value, 'disable')
})

test('singleton property tables keep paired fields and span incomplete or wide rows', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, {
    row: { first: 'one', second: 'two', third: 'three', banner: 'long line\\n'.repeat(20), final: 'last' },
    subsection: 'example',
  }))
  assert.match(html, /<dl class="fw-property-table" data-property-columns="auto">/)
  assert.match(html, /class="fw-property-row"><dt>First<\/dt>/)
  assert.match(html, /class="fw-property-row"><dt>Second<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full"><dt>Third<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full fw-property-row-wide"><dt>Banner<\/dt>/)
  assert.match(html, /class="fw-property-row fw-property-row-full"><dt>Final<\/dt>/)
  assert.doesNotMatch(html, /data-workspace-viewport|data-virtualized/)
})

test('singleton property table shares inventory table border and surface tokens', () => {
  const propertyCss = readFileSync(new URL('../../../src/components/common/PropertyTable.css', import.meta.url), 'utf8')
  const tableCss = readFileSync(new URL('../../../src/components/common/DataTable.module.css', import.meta.url), 'utf8')
  const rule = propertyCss.match(/\.fw-property-table\s*\{([^}]*)\}/)?.[1] ?? ''
  assert.match(rule, /border:\s*1px solid var\(--table-outer-border\)/)
  assert.match(rule, /background:\s*var\(--surface\)/)
  assert.match(rule, /gap:\s*0;/)
  const rowRule = propertyCss.match(/\.fw-property-row\s*\{([^}]*)\}/)?.[1] ?? ''
  assert.match(rowRule, /gap:\s*0;/)
  assert.match(rowRule, /border-block-start:\s*1px solid var\(--table-border\)/)
  assert.match(propertyCss, /\.fw-property-row:first-child\s*\{[^}]*border-block-start:\s*0;/)
  assert.match(propertyCss, /\.fw-property-row > dd\s*\{[^}]*border-inline-start:\s*1px solid var\(--table-border\)/)
  assert.match(propertyCss, /:nth-child\(even of \.fw-property-row:not\(\.fw-property-row-full\)\)\s*\{[^}]*border-inline-start:\s*1px solid var\(--table-border\)/)
  assert.match(propertyCss, /\.fw-property-row:first-child:not\(\.fw-property-row-full\) \+ \.fw-property-row\s*\{[^}]*border-block-start:\s*0;/)
  assert.match(propertyCss, /\.fw-property-row-wide > dd\s*\{[^}]*border-inline-start:\s*0;[^}]*border-block-start:\s*1px solid var\(--table-border\)/)
  assert.match(tableCss, /border:\s*1px solid var\(--table-outer-border\)/)
  assert.match(tableCss, /border-right:\s*1px solid var\(--table-border\)/)
  assert.match(propertyCss, /\.fw-property-row > dt\s*\{[^}]*background:\s*var\(--surface-muted\)/)
})

test('Overview property formatting preserves raw source evidence and qualifies connectivity', () => {
  const raw = [
    { label: 'WAN IP / Netmask', value: '192.0.2.2/255.255.255.0', detail: 'Interface: wan1' },
    { label: 'Primary DNS', value: '1.1.1.1', detail: 'Secondary: 8.8.8.8' },
    { label: 'Internet Connectivity', value: 'Connected (Direct Public IP)', detail: 'public WAN evidence' },
  ]
  const snapshot = structuredClone(raw)
  const result = presentation.overviewPropertyItems(raw)
  assert.deepEqual(raw, snapshot)
  assert.deepEqual(result.map(({ label, value }) => [label, value]), [
    ['WAN IP / Prefix', '192.0.2.2/24'], ['WAN Interface', 'wan1'],
    ['Primary DNS', '1.1.1.1'], ['Secondary DNS', '8.8.8.8'],
    ['Internet Connectivity', 'Direct public IP configured'],
  ])
  assert.equal(result.at(-1).detail, 'public WAN evidence')
  const invalid = { label: 'WAN IP / Netmask', value: '192.0.2.2/255.0.255.0', detail: 'wan2: 192.0.2.3' }
  assert.deepEqual(presentation.overviewPropertyItems([invalid]), [invalid])
})

test('cross-vendor system overview preserves scoped configuration evidence', () => {
  const item = (data, label) => extendedSystemOverviewItems(data).find(row => row.label === label)
  const juniper = { vendor: 'juniper_srx', source: { time_zone: 'Asia/Kuala_Lumpur', version: '23.4R2' }, sections: {
    system_dns: [{ name: '192.0.2.53' }, { name: '192.0.2.54', routing_instance: 'mgmt_junos' }],
    system_ntp: [{ name: '192.0.2.123' }], interfaces: [{ name: 'fxp0.0', ip: ['192.0.2.1/24', '2001:db8::1/64'] }],
    juniper_chassis_cluster: [{ scope: 'root', cluster_id: 7 }], juniper_redundancy_groups: [{ scope: 'root', name: 1 }],
  } }
  assert.equal(item(juniper, 'DNS Servers').value, '192.0.2.53, 192.0.2.54')
  assert.equal(item(juniper, 'NTP Servers').value, '192.0.2.123')
  assert.equal(item(juniper, 'Management IP').value, '192.0.2.1/24, 2001:db8::1/64')
  assert.equal(item(juniper, 'Timezone').value, 'Asia/Kuala_Lumpur')
  assert.equal(haOverviewInfo(juniper).items.find(row => row.label === 'Runtime Status').value, 'Unverified')
  const asa = { vendor: 'cisco_asa', serial_number: 'synthetic-serial', source: { management: { system: { timezone_name: 'MYT' } }, failover: { config: { enabled: true, unit_role: 'primary' } } }, sections: { interfaces: [{ name: 'Management0/0', management_only: true, ip: ['192.0.2.5/24'] }] } }
  assert.equal(item(asa, 'Serial Number').value, 'synthetic-serial')
  assert.equal(item(asa, 'Management IP').value, '192.0.2.5/24')
  assert.equal(haOverviewInfo(asa).items.find(row => row.label === 'Configured Role').value, 'primary')
  const cp = { vendor: 'checkpoint', source_version: '1.9', source_metadata: { api_version: '1.9' }, sections: { system_global: [{ hostname: 'gaia', management_interface: 'eth0' }], system_dns: [{ resolvers: ['192.0.2.53', '192.0.2.54', '192.0.2.55'] }], interfaces: [{ name: 'eth0', gaia_source_present: true, ip: '192.0.2.6/24' }], clusters: [{ name: 'cluster-a' }] } }
  assert.equal(item(cp, 'Firmware Version').value, null)
  assert.equal(item(cp, 'DNS Servers').value, '192.0.2.53, 192.0.2.54, 192.0.2.55')
  assert.equal(item(cp, 'Management IP').value, '192.0.2.6/24')
  assert.equal(haOverviewInfo(cp).items.find(row => row.label === 'Runtime Status').value, 'Unverified')
  const ftd = { vendor: 'cisco_ftd', source_plane: 'fmc-backup', source_version: 'FMC 7.6', source_metadata: { device_identity_evidence: { ha_role: 'PRIMARY', management_ip: '192.0.2.7' } } }
  assert.equal(item(ftd, 'Firmware Version').value, null)
  assert.match(item(ftd, 'Management IP').detail, /candidate/)
  assert.equal(haOverviewInfo(ftd).items.find(row => row.label === 'Archived Role Candidate').value, 'PRIMARY')
  const multiple = { vendor: 'fortigate', sections: { ha_config: [{ mode: 'a-p' }, { mode: 'standalone' }] } }
  assert.equal(haOverviewInfo(multiple).enabled, false)
  assert.equal(haOverviewInfo(multiple).title, 'Multiple HA records')
  assert.equal(item({ vendor: 'fortigate', sections: { system_global: [{ hostname: 'fg' }] } }, 'Admin Ports').value, null)
})

test('DNS scope conflicts and manager versions are not reported as one firewall identity', () => {
  const dns = data => systemOverviewItems(data)[2]
  const scoped = { vendor: 'palo_alto', sections: { system_settings: [
    { hostname: 'pa-a', dns_setting: { servers: { primary: '192.0.2.53' } } },
    { hostname: 'pa-b', dns_setting: { servers: { primary: '192.0.2.54' } } },
  ] } }
  assert.equal(dns(scoped).value, null)
  assert.match(dns(scoped).detail, /Conflicting/)
  const asa = { vendor: 'cisco_asa', source: { management: {
    dns_settings: [{ context: 'root', name_servers: ['192.0.2.53', '192.0.2.54', '192.0.2.55'] }],
    dns: [{ name: 'Other', name_servers: ['192.0.2.99'] }],
  } } }
  assert.equal(dns(asa).value, '192.0.2.53')
  assert.equal(dns(asa).detail, 'Secondary: 192.0.2.54, 192.0.2.55')
  asa.source.management.dns_settings.push({ context: 'other', name_servers: ['192.0.2.99'] })
  assert.equal(dns(asa).value, null)
  assert.match(dns(asa).detail, /contexts/)
  assert.equal(systemOverviewItems({ vendor: 'cisco_ftd', source_plane: 'fmc-rest-bundle', source_version: '7.6.0' })[4].value, null)
})

test('system settings layout follows vendor configuration families, never filtered record counts', () => {
  const { isScopedSettingsSection } = presentation
  for (const vendor of ['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint']) {
    for (const key of ['system_global', 'system_settings', 'ha_config', 'ssh_settings']) assert.equal(isScopedSettingsSection(key, vendor), true, vendor + ':' + key)
    for (const key of ['snmp_communities', 'snmp_users', 'automation_stitches', 'email_server_profiles', 'access_control_logging_settings', 'addresses', 'future_system_config']) assert.equal(isScopedSettingsSection(key, vendor), false, vendor + ':' + key)
  }
  for (const key of ['system_dns', 'system_ntp', 'syslog_settings']) assert.equal(isScopedSettingsSection(key, 'juniper_srx'), false)
  for (const key of ['system_ntp', 'syslog_settings']) assert.equal(isScopedSettingsSection(key, 'checkpoint'), false)
  assert.equal(isScopedSettingsSection('system_dns', 'checkpoint'), true)
  for (const key of ['system_dns', 'system_ntp', 'syslog_settings']) assert.equal(isScopedSettingsSection(key, 'fortigate'), true)
})

test('global settings retain property layout when navigating from an inventory scope', () => {
  const harness = createHookHarness()
  const { SourceReport } = loadSourceReport(harness.hooks)
  const data = { vendor: 'fortigate', sections: {
    system_global: [{ hostname: 'global-device' }],
    system_settings: [{ vdom: 'root', admintimeout: 5 }, { vdom: 'tenant', admintimeout: 10 }],
    snmp_communities: [{ id: 1, vdom: 'root' }, { id: 2, vdom: 'tenant' }],
  } }
  const render = () => { harness.resetCursor(); return nodes(SourceReport({ data, activeSection: 'System & Logs', excelProfile: 'fast', onExcelProfileChange() {}, exporting: false, exportStatus: '', onExport() {} })) }
  let tree = render()
  const settings = tree.find(node => node.props.id === 'subsection-tab-system_settings')
  assert.ok(settings)
  settings.props.onClick()
  tree = render()
  const scope = tree.find(node => node.props['aria-label'] === 'Filter settings scope')
  assert.ok(scope)
  scope.props.onChange({ target: { value: 'tenant' } })
  tree = render()
  assert.equal(tree.find(node => node.props['aria-label'] === 'Filter settings scope').props.value, 'tenant')
  tree.find(node => node.props.id === 'subsection-tab-system_global').props.onClick()
  tree = render()
  assert.ok(tree.some(node => node.props.className === 'fw-singleton-grid-wrap'))
  // The hook harness intentionally does not expand SingletonPropertyGrid's internals.
  // Assert that exactly the unscoped global record reaches the real property-grid renderer.
  const grids = tree.filter(node => node.type?.name === 'SingletonPropertyGrid')
  assert.equal(grids.length, 1)
  assert.equal(grids[0].props.subsection, 'system_global')
  assert.equal(grids[0].props.row.hostname, 'global-device')
  const groups = presentation.singletonPropertyGroups(grids[0].props.row, 'system_global', 'fortigate').groups
  assert.ok(groups.flatMap(group => group.fields).some(field => field.key === 'hostname' && field.value === 'global-device'))
  assert.ok(!tree.some(node => node.props.placeholder === 'Filter rows...'))
  assert.ok(!tree.some(node => node.props['aria-label'] === 'Filter settings scope'))
})

test('FortiGate NTP overview and property grid agree on the configured server and synchronization state', async () => {
  const { SingletonPropertyGrid } = await vite.load('/src/features/report/SingletonPropertyGrid.tsx')
  const row = { vdom: 'root', ntpsync: 'enable', type: 'custom', key_configured: false,
    ntpservers: [{ id: 1, server: '192.0.2.123', key_configured: false }] }
  const original = structuredClone(row)
  const overview = settings => extendedSystemOverviewItems({ vendor: 'fortigate', sections: { system_ntp: settings } }).find(item => item.label === 'NTP Servers')
  assert.equal(overview([row]).value, '192.0.2.123')
  assert.equal(overview([row]).detail, 'Synchronization enabled')
  assert.equal(overview([{ ...row, ntpsync: 'disable' }]).detail, 'Synchronization disabled')
  assert.equal(overview([{ ...row, ntpsync: undefined }]).detail, null)
  assert.equal(overview([{ ntpservers: [], ntp_servers: [{ server: '192.0.2.124' }] }]).value, '192.0.2.124')
  assert.equal(overview([{ ntpservers: row.ntpservers, ntpserver: row.ntpservers }]).value, '192.0.2.123')
  assert.equal(overview([{ type: 'fortiguard', ntpsync: 'enable' }]).value, 'FortiGuard')
  assert.match(overview([{ ...row, type: 'fortiguard' }]).detail, /Stored custom servers: 192.0.2.123/)
  assert.equal(overview([]).value, null)
  const html = renderToStaticMarkup(createElement(SingletonPropertyGrid, { row, subsection: 'system_ntp', vendor: 'fortigate' }))
  for (const label of ['NTP Settings', 'NTP Synchronization', 'Enabled', 'Server Type', 'Custom', 'NTP Servers (1)', 'Server Address', 'Authentication Key', '192.0.2.123']) assert.ok(html.includes(label), label)
  assert.ok((html.match(/>Not configured</g) || []).length >= 2)
  assert.doesNotMatch(html, />false<|>Ntpsync<|>Ntpservers/)
  assert.deepEqual(row, original)
})

test('shared field labels preserve technical capitalization across all vendor models', () => {
  const examples = {
    fortigate: { snat_route_change: 'SNAT Route Change', bgp_as: 'BGP AS', ebgp_multipath: 'eBGP Multipath', mclag_icl_port: 'MCLAG ICL Port', poe_detection_type: 'PoE Detection Type', utm_status: 'UTM Status' },
    palo_alto: { hip_profiles: 'HIP Profiles', ndp_proxy_enabled: 'NDP Proxy Enabled', sdwan_interface_profile: 'SD-WAN Interface Profile', netflow_profile: 'NetFlow Profile', ssl_to_ipsec: 'SSL-to-IPsec Assistant' },
    juniper_srx: { ospfv3_export: 'OSPFv3 Export', vrrp_group: 'VRRP Group', lldp_enable: 'LLDP Enable' },
    cisco_asa: { ikev1_transform_sets: 'IKEv1 Transform Sets', syn_cookie_mss: 'SYN Cookie MSS', crl_settings: 'CRL Settings', aaa_enabled: 'AAA Enabled' },
    cisco_ftd: { pfs_enabled: 'PFS Enabled', vti: 'VTI', esp_encryption: 'ESP Encryption', ikev2_hex_psk_only: 'IKEv2 Hexadecimal PSK Only' },
    checkpoint: { bond_lacp_rate: 'Bond LACP Rate', uid: 'UID', section_uids: 'Section UIDs', psk_configured: 'Pre-shared Key Configured' },
  }
  for (const [vendor, fields] of Object.entries(examples)) {
    for (const [key, expected] of Object.entries(fields)) {
      assert.equal(fieldLabel(key, '', vendor), expected, vendor + ':' + key)
      assert.equal(tableColumnLabel(key, '', vendor), expected, vendor + ':' + key)
    }
  }
  assert.equal(fieldLabel('snat-route-change'), 'SNAT Route Change')
  assert.equal(fieldLabel('management_access', 'interfaces', 'fortigate'), 'Management access')
  assert.equal(fieldLabel('management_access', 'interfaces', 'juniper_srx'), 'Configured host-inbound services')
  assert.equal(tableColumnLabel('management_access', 'interfaces', 'juniper_srx'), 'Configured host-inbound services')
  assert.equal(fieldLabel('type', 'system_ntp', 'fortigate'), 'Server Type')
  assert.equal(fieldLabel('type', 'interfaces', 'fortigate'), 'Type')
  assert.equal(fieldLabel('ntpservers'), 'NTP Servers')
  assert.equal(fieldLabel('srcaddr'), 'Source address')
  assert.equal(tableColumnLabel('srcaddr', 'policies', 'fortigate'), 'Src Addr')
})

test('property grids share acronym-aware labels without modifying source data', () => {
  const row = { snat_route_change: 'enable', additional_settings: { bgp_as: 65001 }, name: 'snat_customer_HQ' }
  const original = structuredClone(row)
  const { groups } = presentation.singletonPropertyGroups(row, 'system_global', 'fortigate')
  const fields = groups.flatMap(group => group.fields)
  assert.ok(fields.some(field => field.label === 'SNAT Route Change'))
  assert.ok(fields.some(field => field.label === 'BGP AS'))
  assert.deepEqual(row, original)
})
