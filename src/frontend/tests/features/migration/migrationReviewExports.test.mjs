import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

import { ROOT, loadModuleGraph, loadAdapter, mockBackendRecommendations } from './migrationWorkflowFixtures.mjs'

test('buildMigrationHtmlReport renders self-contained comparison HTML and escapes untrusted text', () => {
  const htmlMod = loadModuleGraph('src/features/migration/migrationHtmlReport.ts')
  const html = htmlMod.buildMigrationHtmlReport({
    sourceVendor: 'fortigate',
    targetLabel: 'Palo Alto PAN-OS',
    baseline: 'PAN-OS 11.1',
    format: '.set',
    result: {
      pairId: 'fortigate_to_palo_alto',
      targetLabel: 'Palo Alto PAN-OS',
      status: 'PARTIAL',
      statusLabel: 'Partial candidate — review exclusions',
      convertedFamilies: [{ family: 'Objects', label: 'Objects', count: 1 }],
      convertedItems: [
        {
          category: 'Objects',
          family: 'address',
          sourceName: 'net_<script>1',
          targetName: 'net_pan_1',
          scope: 'root',
          disposition: 'CREATE',
          detail: 'Scope: vsys1',
          attributes: { address_type: 'ip-netmask', value: '10.0.0.1/32', target_vsys: 'vsys1' },
        },
        {
          category: 'Policies',
          family: 'security_rule',
          sourceName: 'allow1',
          targetName: 'allow1',
          scope: 'root',
          disposition: 'CREATE',
          detail: 'Scope: vsys1',
          attributes: { from_zones: ['trust'], to_zones: ['untrust'], sources: ['net_pan_1'], destinations: ['any'], services: ['TCP_443'], action: 'allow', log_end: true },
        },
      ],
      convertedTotal: 2,
      excludedCount: 1,
      excludedReasons: [{ label: 'VPN', count: 1, reason: 'SSL-VPN requires manual IPSec setup' }],
      excludedItems: [
        {
          category: 'VPN',
          family: 'vpn',
          sourceName: 'sslvpn',
          targetName: '—',
          disposition: 'MANUAL',
          detail: 'SSL-VPN requires manual IPSec setup',
        },
      ],
      commandCount: 1,
      commandPreview: 'set address net_pan_1 ip-netmask 10.0.0.1/32 # <img src=x>',
      downloads: [],
    },
    mappingColumns: [
      { role: 'target_interface', label: 'Target Interface' },
      { role: 'target_zone', label: 'Target Zone' },
    ],
    mappingRows: [
      {
        id: 'root::port1',
        sourceName: 'port1',
        scope: 'root',
        fields: {
          target_interface: { key: 'if1', label: 'port1', value: 'ethernet1/1', groupKind: 'mapping', fieldRole: 'target_interface' },
          target_zone: { key: 'z1', label: 'port1', value: 'port1', groupKind: 'mapping', fieldRole: 'target_zone' },
        },
      },
    ],
    globalFields: [
      { key: 'vr', label: 'Virtual Router', value: 'default', groupKind: 'global', fieldRole: 'value' },
    ],
    matchValues: { if1: 'ethernet1/1', z1: 'port1', vr: 'default' },
  })

  assert.ok(html.startsWith('<!doctype html>'))
  assert.ok(html.includes('FortiGate FortiOS &rarr; Palo Alto PAN-OS'))
  assert.ok(html.includes('ethernet1/1'))
  assert.ok(html.includes('net_pan_1'))
  assert.ok(html.includes('SSL-VPN requires manual IPSec setup'))
  assert.ok(html.includes('Value / Members'))
  assert.ok(html.includes('From Zone'))
  assert.ok(html.includes('To Zone'))
  assert.ok(html.includes('TCP_443'))
  assert.ok(html.includes('net_&lt;script&gt;1'))
  assert.ok(html.includes('&lt;img src=x&gt;'))
  assert.ok(!html.includes('net_<script>1'))
  assert.ok(!html.includes('<img src=x>'))
})

test('buildConvertedSectionTables formats firewall sections and omits empty categories', () => {
  const tableMod = loadModuleGraph('src/features/migration/migrationResultTables.ts')
  const sections = tableMod.buildConvertedSectionTables([
    {
      category: 'Policies',
      family: 'security_rule',
      sourceName: '10',
      targetName: 'Allow_Web',
      disposition: 'CREATE',
      detail: '',
      attributes: {
        from_zones: ['trust'],
        sources: ['LAN_Net'],
        to_zones: ['untrust'],
        destinations: ['any'],
        services: ['HTTPS'],
        action: 'allow',
        log_end: true,
      },
    },
    {
      category: 'Interfaces & Zones',
      family: 'interface',
      sourceName: 'port1',
      targetName: 'ethernet1/1',
      disposition: 'CREATE',
      detail: '',
      attributes: {
        interface_family: 'layer3',
        ipv4_addresses: ['192.168.1.1/24'],
        zone: 'trust',
        virtual_router: 'default',
      },
    },
    {
      category: 'Objects',
      family: 'address',
      sourceName: 'LAN_Net',
      targetName: 'LAN_Net',
      disposition: 'CREATE',
      detail: '',
      attributes: { address_type: 'ip-netmask', value: '192.168.1.0/24', target_vsys: 'vsys1' },
    },
    {
      category: 'Services',
      family: 'service',
      sourceName: 'HTTPS',
      targetName: 'HTTPS',
      disposition: 'CREATE',
      detail: '',
      attributes: { protocol: 'tcp', destination_port: '443', target_vsys: 'vsys1' },
    },
    {
      category: 'NAT',
      family: 'nat_rule',
      sourceName: 'nat_out',
      targetName: 'Outbound_NAT',
      disposition: 'CREATE',
      detail: '',
      attributes: {
        source_translation_type: 'dynamic-ip-and-port',
        source_addresses: ['LAN_Net'],
        translated_addresses: ['WAN_IP'],
        from_zones: ['trust'],
        to_zones: ['untrust'],
      },
    },
    {
      category: 'Routing',
      family: 'static_route',
      sourceName: 'default_route',
      targetName: 'default_route',
      disposition: 'CREATE',
      detail: '',
      attributes: {
        destination: '0.0.0.0/0',
        nexthop: '203.0.113.1',
        interface: 'ethernet1/1',
        virtual_router: 'default',
        admin_distance: 10,
      },
    },
  ])

  assert.deepEqual(
    sections.map((s) => s.category),
    ['Interfaces & Zones', 'Objects', 'Services', 'Policies', 'NAT', 'Routing'],
  )

  const ifSec = sections[0]
  assert.equal(ifSec.rows[0].cells.target, 'ethernet1/1')
  assert.equal(ifSec.rows[0].cells.ip_members, '192.168.1.1/24')
  assert.equal(ifSec.rows[0].cells.zone_scope, 'trust')

  const polSec = sections[3]
  assert.deepEqual(
    polSec.columns.map((c) => c.label),
    ['Rule Name', 'From Zone', 'Source', 'To Zone', 'Destination', 'Service', 'Action', 'State', 'Schedule', 'Source ID', 'Log'],
  )
  assert.equal(polSec.rows[0].cells.rule, 'Allow_Web')
  assert.equal(polSec.rows[0].cells.from_zone, 'trust')
  assert.equal(polSec.rows[0].cells.action, 'allow')
  assert.equal(polSec.rows[0].cells.log, 'Session End')

  const natSec = sections[4]
  assert.equal(natSec.rows[0].cells.zones, 'trust → untrust')
  assert.ok(natSec.rows[0].cells.translated.includes('WAN_IP'))

  const rtSec = sections[5]
  assert.equal(rtSec.rows[0].cells.destination, '0.0.0.0/0')
  assert.equal(rtSec.rows[0].cells.nexthop, '203.0.113.1')
  assert.equal(rtSec.rows[0].cells.metric, '10')
})

test('blocked items retain every reason and cannot be counted as generated', () => {
  const { summarizePlanItems, resolveSimpleStatus } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const summary = summarizePlanItems([{ family: 'policy', render_disposition: 'CREATE', blockers: ['missing zone', 'missing route'], dependencies: ['route1'] }])
  assert.equal(summary.convertedTotal, 0)
  assert.equal(summary.excludedCount, 1)
  assert.match(summary.excludedItems[0].detail, /missing zone; missing route/)
  assert.equal(summary.excludedItems[0].disposition, 'BLOCK')
  assert.equal(resolveSimpleStatus('BLOCKED', 0, 0), 'PARTIAL')
})

test('manual task CSV escapes spreadsheet formulas and retains reason codes', () => {
  const { buildManualTasksCsv } = loadModuleGraph('src/features/migration/migrationReviewExports.ts')
  const csv = buildManualTasksCsv([{ category: 'VPN', sourceName: '=SUM(1,2)', targetName: 'peer', disposition: 'BLOCK', detail: 'MANUAL_PSK_REQUIRED', attributes: { dependencies: ['route1'] } }])
  assert.ok(csv.includes("'=SUM(1,2)"))
  assert.ok(csv.includes('MANUAL_PSK_REQUIRED'))
  assert.ok(csv.includes('route1'))
  assert.ok(csv.includes('Supply the approved pre-shared key'))
})

test('review package stores native ZIP headers, file data and directory without modifying artifacts', async () => {
  const { buildReviewPackage } = loadModuleGraph('src/features/migration/migrationReviewExports.ts')
  const blob = buildReviewPackage({'README.txt':'123456789','manifest.json':'{}'})
  const data = new DataView(await blob.arrayBuffer())
  assert.equal(data.getUint32(0,true), 0x04034b50)
  assert.equal(data.getUint32(14,true), 0xcbf43926)
  const end = data.byteLength - 22
  assert.equal(data.getUint32(end,true), 0x06054b50)
  assert.equal(data.getUint16(end+10,true), 2)
  assert.equal(data.getUint32(data.getUint32(end+16,true),true),0x02014b50)
  assert.throws(() => buildReviewPackage({'../escape':'bad'}))
})

test('PAN conversion results surface concrete render blockers and skip disabled routes', () => {
  const { summarizePlanItems } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const summary = summarizePlanItems([
    { source_object_type: 'address_group', source_name: 'G', render_disposition: 'BLOCK',
      export_category: 'PREREQUISITE', render_blockers: ['Blocked prerequisite: address A (root)'] },
    { source_object_type: 'static_route', source_name: '8', render_disposition: 'BLOCK',
      export_category: 'DISABLED_SOURCE', blocking_reasons: ['disabled source route'] },
    { source_object_type: 'address', source_name: 'valid', render_disposition: 'CREATE',
      blocking_reasons: [], warnings: ['Subnet normalized'] },
  ])
  assert.equal(summary.convertedTotal, 1)
  assert.match(summary.excludedItems[0].detail, /Blocked prerequisite: address A/)
  assert.equal(summary.excludedItems[1].disposition, 'SKIP')
})

test('review classification separates source evidence without changing approval', () => {
  const { summarizePlanItems, groupReviewItems, reviewSummary, coverageReviewRows, friendlyFamilyLabel, expandGenericDispositionSelection } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const rows = [
    { key:'a', family:'address', render_disposition:'CREATE', source_name:'server', dependencies:[] },
    { key:'b', family:'interface', status:'NEEDS_INPUT', source_name:'wan', dependencies:[] },
    { key:'c', family:'ssl_vpn_host_check_software', status:'UNSUPPORTED', source_name:'endpoint', review_usage:'UNKNOWN', dependencies:[] },
    { key:'d', family:'source_sections', status:'UNSUPPORTED', source_name:'hardware', review_classification:'REFERENCE_ONLY', review_reason:'Platform-specific', dependencies:[] },
    { key:'e', family:'source_sections', status:'UNSUPPORTED', source_name:'constraint1', review_group:{family:'waf_profile',name:'default'}, source_vdom:'root', dependencies:[] },
    { key:'f', family:'source_sections', status:'UNSUPPORTED', source_name:'constraint2', review_group:{family:'waf_profile',name:'default'}, source_vdom:'root', dependencies:[] },
  ]
  const result = summarizePlanItems(rows)
  const review = [...result.convertedItems, ...result.excludedItems]
  assert.equal(review[0].reviewClassification, 'Ready')
  assert.equal(review[1].reviewClassification, 'Needs input')
  assert.equal(review[2].reviewClassification, 'Manual')
  assert.equal(review[3].reviewClassification, 'Reference only')
  assert.equal(review[2].category, 'Authentication')
  assert.equal(friendlyFamilyLabel('wildcard_fqdns'), 'Objects')
  assert.equal(friendlyFamilyLabel('vip_groups'), 'NAT')
  const grouped = groupReviewItems(review)
  assert.equal(grouped.length, 5)
  assert.equal(grouped.at(-1).attributes.records.length, 2)
  assert.equal(reviewSummary(grouped).reduce((n, row) => n + row.total, 0), 6)
  assert.deepEqual(expandGenericDispositionSelection(rows.map(row => ({...row, render_disposition: row.render_disposition || 'BLOCK'})), ['Objects']), ['a'])
  const inventory = coverageReviewRows({records: [
    {source_path:'system np6xlite', source_name:'np6xlite_0', plan_item_keys:[], review_classification:'REFERENCE_ONLY'},
    {source_path:'firewall address', source_name:'server', plan_item_keys:['a']},
  ]})
  assert.equal(inventory.length, 1)
  assert.equal(summarizePlanItems(inventory).excludedItems[0].reviewClassification, 'Reference only')
})

test('coverage review accepts unnamed inventory rows and count-only reports without inventing records', () => {
  const { coverageReviewRows, buildCommandTextConversionResult } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const record = { source_vdom: null, source_scope: 'global', source_path: 'system global', source_name: null, status: 'UNSUPPORTED' }
  const rows = coverageReviewRows({ records: [record] })
  assert.equal(rows.length, 1)
  assert.equal(rows[0].source_name, 'system global')
  assert.equal(record.source_name, null)
  assert.deepEqual(coverageReviewRows({ manual_records: 2 }), [])
  const result = buildCommandTextConversionResult('palo_alto_to_juniper_srx', 'Juniper SRX', { coverage: { manual_records: 2 }, plan_status: 'PARTIAL' }, 0, '', [])
  assert.equal(result.status, 'PARTIAL')
  assert.equal(result.excludedCount, 0)
})

test('review records CSV retains individual rows and safe review fields without raw evidence', () => {
  const { buildReviewRecordsCsv } = loadModuleGraph('src/features/migration/migrationReviewExports.ts')
  const row = { category: 'VPN', family: 'vpn', sourceName: '=SUM(1,2)', targetName: 'peer', scope: 'root', disposition: 'BLOCK',
    detail: 'MANUAL_PSK_REQUIRED', attributes: { technical_reasons: ['MANUAL_PSK_REQUIRED'], dependencies: ['route1'], arbitrary: 'DO_NOT_EXPORT_RAW_JSON' },
    commands: ['DO_NOT_EXPORT_COMMANDS'], reviewGroup: { family: 'vpn', name: 'group' } }
  const csv = buildReviewRecordsCsv([row, { ...row, sourceName: 'second "record"' }, { ...row, sourceName: 'ready', disposition: 'CREATE', reviewClassification: 'Ready' }])
  assert.ok(csv.startsWith('\uFEFF'))
  assert.equal(csv.trimEnd().split('\r\n').length, 4)
  assert.ok(csv.includes("'=SUM(1,2)") && csv.includes('second ""record""'))
  assert.ok(csv.includes('MANUAL_PSK_REQUIRED') && csv.includes('route1'))
  assert.ok(csv.includes('Supply the approved pre-shared key') && csv.includes('Validate the candidate against the target'))
  assert.ok(!csv.includes('DO_NOT_EXPORT_RAW_JSON') && !csv.includes('DO_NOT_EXPORT_COMMANDS'))
})
