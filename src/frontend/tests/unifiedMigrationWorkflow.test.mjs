import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

const ROOT = path.resolve(new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))

function loadModuleGraph(entryRelPath, fetchImpl = async () => ({})) {
  const cache = new Map()
  const loadModule = (absPath) => {
    const normalized = path.normalize(absPath)
    if (cache.has(normalized)) return cache.get(normalized).exports
    const source = readFileSync(normalized, 'utf8')
    const compiled = ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    }).outputText
    const mod = { exports: {} }
    cache.set(normalized, mod)
    const req = (spec) => {
      if (spec.endsWith('api/client') || spec.endsWith('/client')) {
        return {
          postJson: (url, body) => fetchImpl('POST_JSON', url, body),
          postBlob: (url, body) => fetchImpl('POST_BLOB', url, body),
        }
      }
      const resolvedBase = path.resolve(path.dirname(normalized), spec)
      const candidates = [resolvedBase, `${resolvedBase}.ts`, `${resolvedBase}.tsx`]
      const target = candidates.find((c) => {
        try { readFileSync(c, 'utf8'); return true } catch { return false }
      })
      if (!target) throw new Error(`Cannot resolve ${spec} from ${normalized}`)
      return loadModule(target)
    }
    new Function('require', 'exports', 'module', compiled)(req, mod.exports, mod)
    return mod.exports
  }
  return loadModule(path.join(ROOT, entryRelPath))
}

function loadAdapter(fetchImpl) {
  return loadModuleGraph('src/features/migration/unifiedMigrationAdapter.ts', fetchImpl)
}

test('UNIFIED_PAIR_CATALOG covers all 9 directional migration pairs', () => {
  const adapter = loadAdapter(async () => ({}))
  assert.equal(adapter.UNIFIED_PAIR_CATALOG.length, 9)
  const ids = new Set(adapter.UNIFIED_PAIR_CATALOG.map((p) => p.id))
  for (const expected of [
    'fortigate_to_palo_alto',
    'fortigate_to_cisco_asa',
    'fortigate_to_juniper_srx',
    'fortigate_to_checkpoint',
    'palo_alto_to_fortigate',
    'palo_alto_to_juniper_srx',
    'palo_alto_to_cisco_asa',
    'palo_alto_to_checkpoint',
    'palo_alto_to_cisco_ftd',
  ]) {
    assert.ok(ids.has(expected), `Missing pair ${expected}`)
  }
})

test('fortigate_to_palo_alto minimizes user matching and auto-converts when all items are proposed', async () => {
  const calls = []
  const adapter = loadAdapter(async (_method, url, body) => {
    calls.push({ url, body })
    if (url === '/api/migration/design/prepare') {
      return {
        decision_document: { decisions: [] },
        decisions: {
          decisions: [
            { key: 'd_auto', source_vdom: 'root', source_kind: 'vdom', source_name: 'root', target_field: 'vsys', value: 'vsys1', mode: 'AUTO', review_state: 'CONFIRMED' },
            { key: 'd_proposed', source_vdom: 'root', source_kind: 'interface', source_name: 'port1', target_field: 'target_interface', value: null, suggested_value: 'ethernet1/1', mode: 'PROPOSED', review_state: 'PENDING' },
          ],
        },
        draft: {
          digest: 'dig1',
          context: { workflow_mode: 'OFFLINE_EXPORT', reference_role: null, overrides: {}, service_names: {}, conversion_settings: {} },
          decisions: [
            { decision_key: 'd_auto', source_vdom: 'root', source_kind: 'vdom', source_name: 'root', target_field: 'vsys', status: 'READY', dependencies: [] },
            { decision_key: 'd_standalone', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'target_zone', status: 'READY', dependencies: [] },
            { decision_key: 'd_unsupported', source_vdom: 'root', source_kind: 'interface', source_name: 'ssl.root', target_field: 'target_interface', status: 'UNSUPPORTED', dependencies: [] },
          ],
          configuration: [
            { item_key: 'addr1', group_key: 'item:addr1', family: 'address', source_vdom: 'root', source_kind: 'address', source_name: 'net1', status: 'READY', dependencies: ['d_auto'], configuration: { address_type: 'ip-netmask', value: '10.0.0.0/24' } },
            { item_key: 'pol1', group_key: 'item:pol1', family: 'security_rule', source_vdom: 'root', source_kind: 'policy', source_name: 'allow1', status: 'READY', dependencies: ['item:addr1'], configuration: { from_zones: ['trust'], to_zones: ['untrust'], sources: ['net1'], destinations: ['any'], services: ['TCP_443'], action: 'allow', log_end: true } },
            { item_key: 'ssl1', group_key: 'item:ssl1', family: 'vpn', source_vdom: 'root', source_kind: 'ssl', source_name: 'sslvpn', status: 'UNSUPPORTED', dependencies: [] },
          ],
        },
      }
    }
    if (url === '/api/migration/design/approve') {
      return { decision_document: { signed: true, decisions: [] } }
    }
    if (url === '/api/migrate') {
      return {
        artifact_id: 'art1',
        plan_status: 'READY',
        counts: {},
        render_summary: { create: 2 },
        blocking_reasons: [],
        artifact: {
          commands: ['set address net1 ip-netmask 10.0.0.0/24', 'set rulebase security rules allow1'],
          command_count: 2,
          command_sha256: 'abc',
          signature: 'sig',
          decision_document: { decisions: [] },
          report: {
            items: [
              { item_key: 'addr1', source_object_type: 'address', source_name: 'net1', target_name: 'net1_pan', source_vdom: 'root', target_vsys: 'vsys1', render_disposition: 'CREATE' },
              { item_key: 'pol1', source_object_type: 'security_rule', source_name: 'allow1', target_name: 'allow1', source_vdom: 'root', target_vsys: 'vsys1', render_disposition: 'CREATE' },
              { item_key: 'ssl1', source_object_type: 'vpn', source_name: 'sslvpn', source_vdom: 'root', render_disposition: 'MANUAL', reason: 'SSL-VPN requires manual IPSec setup' },
            ],
            review: { recommendations: [], support_guidance: [] },
          },
        },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_palo_alto', { source_text: 'config' }, {})
  assert.equal(prepared.fields.length, 0)
  assert.equal(prepared.readyCount, 2)
  assert.equal(prepared.manualCount, 1)
  assert.equal(prepared.scopeFamilies.length, 3)
  assert.deepEqual(
    prepared.scopeFamilies.find((f) => f.label === 'Addresses & Groups'),
    { family: 'Addresses & Groups', label: 'Addresses & Groups', ready: 1, needsMapping: 0, manual: 0, total: 1 },
  )
  assert.deepEqual(
    prepared.scopeFamilies.find((f) => f.label === 'VPN & Schedules'),
    { family: 'VPN & Schedules', label: 'VPN & Schedules', ready: 0, needsMapping: 0, manual: 1, total: 1 },
  )

  const result = await adapter.executeUnifiedConversion('fortigate_to_palo_alto', { source_text: 'config' }, prepared, {})
  assert.equal(result.status, 'PARTIAL')
  assert.equal(result.convertedTotal, 2)
  assert.equal(result.excludedCount, 1)
  assert.equal(result.convertedItems.length, 2)
  assert.equal(result.convertedItems[0].sourceName, 'net1')
  assert.equal(result.convertedItems[0].targetName, 'net1_pan')
  assert.equal(result.convertedItems[0].category, 'Addresses & Groups')
  assert.equal(result.convertedItems[0].disposition, 'CREATE')
  assert.equal(result.convertedItems[0].detail, 'Scope: vsys1')
  assert.equal(result.convertedItems[0].attributes.value, '10.0.0.0/24')
  assert.equal(result.convertedItems[1].attributes.action, 'allow')
  assert.deepEqual(result.convertedItems[1].attributes.from_zones, ['trust'])
  assert.equal(result.excludedItems.length, 1)
  assert.equal(result.excludedItems[0].sourceName, 'sslvpn')
  assert.equal(result.excludedItems[0].disposition, 'MANUAL')
  assert.equal(result.excludedItems[0].detail, 'SSL-VPN requires manual IPSec setup')
  assert.equal(result.commandCount, 2)
  assert.equal(result.downloads.length, 2)
  const approveCall = calls.find((c) => c.url === '/api/migration/design/approve')
  assert.ok(approveCall)
  assert.deepEqual(approveCall.body.source, { source_text: 'config' })
  assert.equal(approveCall.body.workflow_mode, 'OFFLINE_EXPORT')
  assert.equal(approveCall.body.reference_role, undefined)
  assert.ok(approveCall.body.selected_groups.includes('d_auto'))
  assert.ok(approveCall.body.selected_groups.includes('d_standalone'))
  assert.ok(!approveCall.body.selected_groups.includes('d_unsupported'))
  assert.ok(approveCall.body.selected_groups.includes('item:addr1'))
  assert.ok(approveCall.body.selected_groups.includes('item:pol1'))
  assert.ok(calls.some((c) => c.url === '/api/migrate'))
})

test('fortigate_to_palo_alto auto-fills zones with sanitized source names and groups interfaces into rows', async () => {
  const adapter = loadAdapter(async (_method, url) => {
    if (url === '/api/migration/design/prepare') {
      return {
        decision_document: { decisions: [] },
        decisions: {
          decisions: [
            { key: 'root:interface:port1:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'port1', target_field: 'target_interface', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:interface:port1:target_zone', source_vdom: 'root', source_kind: 'interface', source_name: 'port1', target_field: 'target_zone', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:interface:ssl.root:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'ssl.root', target_field: 'target_interface', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:interface:ssl.root:target_zone', source_vdom: 'root', source_kind: 'interface', source_name: 'ssl.root', target_field: 'target_zone', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:interface:wan1:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'target_interface', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:interface:FortiClient:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'FortiClient', target_field: 'target_interface', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: 'root:vdom:root:virtual_router', source_vdom: 'root', source_kind: 'vdom', source_name: 'root', target_field: 'virtual_router', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
            { key: '["root","vdom","root","vsys"]', source_vdom: 'root', source_kind: 'vdom', source_name: 'root', target_field: 'vsys', value: null, suggested_value: null, mode: 'REQUIRED', review_state: 'PENDING' },
          ],
        },
        draft: {
          digest: 'dig2',
          context: { overrides: {}, service_names: {}, conversion_settings: {} },
          decisions: [
            { decision_key: 'root:interface:wan1:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'target_interface', proposed_value: 'ethernet1/9', status: 'READY', dependencies: [] },
            { decision_key: 'root:interface:FortiClient:target_interface', source_vdom: 'root', source_kind: 'interface', source_name: 'FortiClient', target_field: 'target_interface', proposed_value: null, status: 'UNSUPPORTED', dependencies: [] },
          ],
          configuration: [],
        },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_palo_alto', { source_text: 'config' }, {})
  const byKey = Object.fromEntries(prepared.fields.map((f) => [f.key, f]))

  assert.equal(byKey['root:interface:port1:target_interface'].value, 'ethernet1/1')
  assert.equal(byKey['root:interface:port1:target_zone'].value, 'port1')
  assert.equal(byKey['root:interface:ssl.root:target_interface'].value, 'ethernet1/3')
  assert.equal(byKey['root:interface:ssl.root:target_zone'].value, 'ssl_root')
  assert.equal(byKey['root:interface:wan1:target_interface'].value, 'ethernet1/9')
  assert.equal(byKey['root:interface:wan1:target_interface'].autoFilled, true)
  assert.equal(byKey['root:interface:FortiClient:target_interface'], undefined)
  assert.equal(byKey['root:vdom:root:virtual_router'].value, 'default')
  assert.equal(byKey['["root","vdom","root","vsys"]'].value, 'vsys1')

  const grouped = adapter.groupUnifiedFields(prepared.fields)
  assert.equal(grouped.globalFields.length, 2)
  assert.equal(grouped.globalFields[0].key, 'root:vdom:root:virtual_router')
  assert.deepEqual(grouped.mappingColumns.map((c) => c.role), ['target_interface', 'target_zone'])
  assert.equal(grouped.mappingRows.length, 3)
  assert.equal(grouped.mappingRows[0].sourceName, 'port1')
  assert.equal(grouped.mappingRows[0].fields.target_interface.value, 'ethernet1/1')
  assert.equal(grouped.mappingRows[0].fields.target_zone.value, 'port1')
  assert.equal(grouped.mappingRows[1].sourceName, 'ssl.root')
  assert.equal(grouped.mappingRows[1].fields.target_zone.value, 'ssl_root')
})

test('fortigate_to_cisco_asa groups interface, nameif, and security_level into one row per source interface', async () => {
  const adapter = loadAdapter(async (_method, url) => {
    if (url.endsWith('/design/prepare')) {
      return {
        requirements: [
          { key: 'target_context', label: 'Target context', source_vdom: null, source_kind: 'global', source_name: 'target_context', target_field: 'target_context', value: null, choices: ['single', 'multiple'] },
          { key: 'interfaces.root.wan1.interface', label: 'wan1 interface', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'interface', value: null, choices: [] },
          { key: 'interfaces.root.wan1.nameif', label: 'wan1 nameif', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'nameif', value: null, choices: [] },
          { key: 'interfaces.root.wan1.security_level', label: 'wan1 security level', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'security_level', value: null, choices: [] },
        ],
        report: { items: [], plan_status: 'READY', findings: [] },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_cisco_asa', { source_text: 'config' }, {})
  const grouped = adapter.groupUnifiedFields(prepared.fields)

  assert.equal(grouped.globalFields.length, 1)
  assert.equal(grouped.globalFields[0].key, 'target_context')
  assert.equal(grouped.globalFields[0].value, 'single')

  assert.deepEqual(grouped.mappingColumns.map((c) => c.role), ['target_interface', 'nameif', 'security_level'])
  assert.equal(grouped.mappingRows.length, 1)
  assert.equal(grouped.mappingRows[0].sourceName, 'wan1')
  assert.equal(grouped.mappingRows[0].fields.target_interface.value, 'GigabitEthernet0/0')
  assert.equal(grouped.mappingRows[0].fields.nameif.value, 'wan1')
  assert.equal(grouped.mappingRows[0].fields.security_level.value, '0')
})

test('fortigate_to_juniper_srx groups interface, unit, and zone into one row per source interface', async () => {
  const adapter = loadAdapter(async (_method, url) => {
    if (url.endsWith('/design/prepare')) {
      return {
        requirements: [
          { key: 'interfaces.root.port2.target_interface', label: 'port2 interface', source_vdom: 'root', source_kind: 'interface', source_name: 'port2', target_field: 'target_interface', value: null, choices: [] },
          { key: 'interfaces.root.port2.unit', label: 'port2 unit', source_vdom: 'root', source_kind: 'interface', source_name: 'port2', target_field: 'unit', value: null, choices: [] },
          { key: 'zones.root.port2', label: 'port2 zone', source_vdom: 'root', source_kind: 'interface', source_name: 'port2', target_field: 'zone', value: null, choices: [] },
        ],
        report: { items: [], plan_status: 'READY', findings: [] },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_juniper_srx', { source_text: 'config' }, {})
  const grouped = adapter.groupUnifiedFields(prepared.fields)

  assert.equal(grouped.globalFields.length, 0)
  assert.deepEqual(grouped.mappingColumns.map((c) => c.role), ['target_interface', 'unit', 'target_zone'])
  assert.equal(grouped.mappingRows.length, 1)
  assert.equal(grouped.mappingRows[0].fields.target_interface.value, 'ge-0/0/1')
  assert.equal(grouped.mappingRows[0].fields.unit.value, '0')
  assert.equal(grouped.mappingRows[0].fields.target_zone.value, 'port2')
})

test('palo_alto_to_fortigate surfaces only unresolved decisions and converts when matched', async () => {
  const adapter = loadAdapter(async (_method, url) => {
    if (url.endsWith('/design/prepare')) {
      return {
        resolved_options: { source_scope: 'vsys1', vdom: 'root', interfaces: {}, zones: {}, routers: {}, profile: {}, timezone: '', policy_settings: {} },
        requirements: {
          source_scopes: ['vsys1'],
          decisions: [
            { key: 'interfaces.ethernet1/1', label: 'ethernet1/1', mode: 'MANUAL', value: null },
            { key: 'vdom', label: 'VDOM', mode: 'AUTO', value: 'root' },
          ],
          findings: [],
        },
        draft: {
          digest: 'd1',
          signature: 's1',
          context: {},
          configuration: [
            { key: 'if1', family: 'interface', source_scope: 'vsys1', source_name: 'ethernet1/1', target_name: 'port1', target_vdom: 'root', settings: [], dependencies: [], render_disposition: 'CREATE', blocking_reasons: [] },
          ],
          findings: [],
        },
        proposals: [],
        effective_values: [],
        issues: [],
      }
    }
    if (url.endsWith('/design/approve')) return { approval: { sig: 'ok' } }
    if (url.endsWith('/build')) {
      return {
        artifact: {
          envelope_type: 'fg_migration_artifact_v1',
          artifact_id: 'fg1',
          signature: 's',
          commands: ['config system interface'],
          command_count: 1,
          command_sha256: 'h',
          report: {
            plan_status: 'READY',
            items: [{ key: 'if1', family: 'interface', render_disposition: 'CREATE', blocking_reasons: [] }],
            render_summary: { create: 1 },
            verification: 'verified',
            deployment_eligibility: { eligible: false, reason: 'offline' },
          },
        },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration('palo_alto_to_fortigate', { source_text: '<config/>' }, {})
  assert.equal(prepared.fields.length, 1)
  assert.equal(prepared.fields[0].key, 'interfaces.ethernet1/1')
  assert.equal(prepared.fields[0].value, 'port1')
  assert.equal(prepared.fields[0].autoFilled, true)
  assert.equal(prepared.fields[0].groupKind, 'mapping')
  assert.equal(prepared.fields[0].sourceName, 'ethernet1/1')

  const result = await adapter.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, prepared, { 'interfaces.ethernet1/1': 'port9' })
  assert.equal(result.status, 'READY')
  assert.equal(result.convertedTotal, 1)
  assert.equal(result.downloads[0].filename, 'fortigate_config.conf')
})

test('UnifiedMigrationWorkflow has removed legacy Advanced review components', () => {
  const componentSource = readFileSync(path.join(ROOT, 'src/features/migration/UnifiedMigrationWorkflow.tsx'), 'utf8')
  for (const forbidden of ['Advanced review', './MigrationReview', './MigrationWorkflow', './MigrationPairWorkflow', 'showAdvanced']) {
    assert.ok(!componentSource.includes(forbidden), `Unexpected legacy reference: ${forbidden}`)
  }
})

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
      statusLabel: 'Converted (partial — manual items excluded)',
      convertedFamilies: [{ family: 'Addresses & Groups', label: 'Addresses & Groups', count: 1 }],
      convertedItems: [
        {
          category: 'Addresses & Groups',
          family: 'address',
          sourceName: 'net_<script>1',
          targetName: 'net_pan_1',
          scope: 'root',
          disposition: 'CREATE',
          detail: 'Scope: vsys1',
          attributes: { address_type: 'ip-netmask', value: '10.0.0.1/32', target_vsys: 'vsys1' },
        },
        {
          category: 'Security Policies',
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
      excludedReasons: [{ label: 'VPN & Schedules', count: 1, reason: 'SSL-VPN requires manual IPSec setup' }],
      excludedItems: [
        {
          category: 'VPN & Schedules',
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
      category: 'Security Policies',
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
      category: 'Addresses & Groups',
      family: 'address',
      sourceName: 'LAN_Net',
      targetName: 'LAN_Net',
      disposition: 'CREATE',
      detail: '',
      attributes: { address_type: 'ip-netmask', value: '192.168.1.0/24', target_vsys: 'vsys1' },
    },
    {
      category: 'Services & Groups',
      family: 'service',
      sourceName: 'HTTPS',
      targetName: 'HTTPS',
      disposition: 'CREATE',
      detail: '',
      attributes: { protocol: 'tcp', destination_port: '443', target_vsys: 'vsys1' },
    },
    {
      category: 'NAT Rules',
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
    ['Interfaces & Zones', 'Addresses & Groups', 'Services & Groups', 'Security Policies', 'NAT Rules', 'Routing'],
  )

  const ifSec = sections[0]
  assert.equal(ifSec.rows[0].cells.target, 'ethernet1/1')
  assert.equal(ifSec.rows[0].cells.ip_members, '192.168.1.1/24')
  assert.equal(ifSec.rows[0].cells.zone_scope, 'trust')

  const polSec = sections[3]
  assert.deepEqual(
    polSec.columns.map((c) => c.label),
    ['Rule Name', 'From Zone', 'Source', 'To Zone', 'Destination', 'Service', 'Action', 'Log'],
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
