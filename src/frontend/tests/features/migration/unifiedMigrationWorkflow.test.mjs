import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

const ROOT = path.resolve(new URL('../../..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))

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
          postMigrationJson: (url, source, payload = {}, opts = {}) =>
            fetchImpl('POST_JSON', url, {
              source,
              ...payload,
              ...(opts?.targetSource ? { target_source: opts.targetSource } : {}),
            }),
          postMigrationBlob: (url, source, payload = {}) =>
            fetchImpl('POST_BLOB', url, { source, ...payload }),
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

function mockBackendRecommendations(pairId, fields) {
  const used = new Set()
  return fields.map((f, idx) => {
    if (f.value && String(f.value).trim()) return f
    if (f.choices?.length) return { ...f, value: f.choices[0], autoFilled: true }
    const role = f.fieldRole
    const src = f.sourceName || f.label.split('(')[0].trim()
    let value = ''
    if (role === 'unit') value = '0'
    else if (role === 'security_level') value = /wan|outside/i.test(src) ? '0' : /lan|inside/i.test(src) ? '100' : '50'
    else if (role === 'nameif') value = src.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || `if_${idx + 1}`
    else if (role === 'target_zone') value = src.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '') || `zone_${idx + 1}`
    else if (role === 'target_interface') {
      const m = src.match(/(\d+)$/)
      let n = m ? Number(m[1]) : idx + 1
      const fmt = (k) => pairId.endsWith('palo_alto') ? `ethernet1/${Math.max(1, k)}`
        : pairId.endsWith('fortigate') ? `port${Math.max(1, k)}`
          : pairId.endsWith('juniper_srx') ? `ge-0/0/${Math.max(0, k - 1)}`
            : `GigabitEthernet0/${Math.max(0, k - 1)}`
      let cand = fmt(n)
      while (used.has(cand)) { n += 1; cand = fmt(n) }
      used.add(cand)
      value = cand
    } else if (f.key === 'vdom') value = 'root'
    else if (f.key.includes('vsys')) value = 'vsys1'
    else if (f.key.includes('virtual_router')) value = 'default'
    return value ? { ...f, value, autoFilled: true } : f
  })
}

function loadAdapter(fetchImpl) {
  const wrappedFetch = async (method, url, body) => {
    try {
      return await fetchImpl(method, url, body)
    } catch (err) {
      if (url === '/api/migration/recommendations' && err instanceof Error && err.message.startsWith('Unexpected ')) {
        return { success: true, fields: mockBackendRecommendations(body.pair_id, body.fields) }
      }
      throw err
    }
  }
  return loadModuleGraph('src/features/migration/unifiedMigrationAdapter.ts', wrappedFetch)
}

test('UNIFIED_PAIR_CATALOG covers all 14 directional migration pairs', () => {
  const adapter = loadAdapter(async () => ({}))
  assert.equal(adapter.UNIFIED_PAIR_CATALOG.length, 14)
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
    'cisco_asa_to_fortigate',
    'cisco_asa_to_palo_alto',
    'cisco_asa_to_cisco_ftd',
    'checkpoint_to_palo_alto',
    'checkpoint_to_fortigate',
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
    prepared.scopeFamilies.find((f) => f.label === 'Objects'),
    { family: 'Objects', label: 'Objects', ready: 1, needsMapping: 0, manual: 0, total: 1 },
  )
  assert.deepEqual(
    prepared.scopeFamilies.find((f) => f.label === 'VPN'),
    { family: 'VPN', label: 'VPN', ready: 0, needsMapping: 0, manual: 1, total: 1 },
  )

  const result = await adapter.executeUnifiedConversion('fortigate_to_palo_alto', { source_text: 'config' }, prepared, {})
  assert.equal(result.status, 'PARTIAL')
  assert.equal(result.convertedTotal, 2)
  assert.equal(result.excludedCount, 1)
  assert.equal(result.convertedItems.length, 2)
  assert.equal(result.convertedItems[0].sourceName, 'net1')
  assert.equal(result.convertedItems[0].targetName, 'net1_pan')
  assert.equal(result.convertedItems[0].category, 'Objects')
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

test('cisco_asa_to_fortigate and cisco_asa_to_palo_alto prepare, preserve dotted subinterfaces, extract multi-context choices, and download', async () => {
  const calls = []
  const adapter = loadAdapter(async (method, url, body) => {
    calls.push({ method, url, body })
    if (url === '/api/migration/cisco_asa_to_fortigate/review') {
      const opts = body.options ?? {}
      if (!opts.source_context) {
        return {
          source_digest: 'sha1',
          deployment_ready: false,
          candidate_commands: [],
          deployable_commands: [],
          decisions: {
            decisions: [
              { decision_id: 'd_ctx', code: 'SOURCE_CONTEXT_REQUIRED', severity: 'blocker', source_reference: 'multi_context_system', reason: 'Select context' },
            ],
          },
          plan: {
            scope: { mode: 'multiple', firewall_mode: 'routed', selected_context: null, available_contexts: ['ctx_a', 'ctx_b'], blocked: true },
            items: [],
            decisions: [],
            deployment_ready: false,
          },
          report: {},
          coverage: {},
          validation: {},
          manifest: {},
        }
      }
      return {
        source_digest: 'sha1',
        deployment_ready: false,
        candidate_commands: ['config firewall address', '  edit "LAN"', '  next', 'end'],
        deployable_commands: [],
        decisions: {
          decisions: [
            { decision_id: 'd_if', code: 'MISSING_INTERFACE_MAPPING', severity: 'blocker', source_context: 'ctx_a', source_reference: 'GigabitEthernet0/0.20', reason: 'Unmapped' },
          ],
        },
        plan: {
          scope: { mode: 'multiple', firewall_mode: 'routed', selected_context: 'ctx_a', available_contexts: ['ctx_a', 'ctx_b'], blocked: false },
          items: [
            {
              item_id: 'addr1', family: 'address', section: 'address', source_references: ['LAN'], source_context: 'ctx_a',
              target_name: 'LAN', target_vdom: 'root', settings: { subnet: ['10.0.0.0 255.255.255.0'] },
              planning_status: 'supported', target_action: 'create', validation_status: 'verified', dependencies: [], decision_codes: [], reasons: [],
            },
            {
              item_id: 'vpn1', family: 'vpn', section: 'ipsec', source_references: ['RA_VPN'], source_context: 'ctx_a',
              target_name: null, target_vdom: 'root',
              planning_status: 'manual_required', target_action: 'none', validation_status: 'blocked', dependencies: [], decision_codes: ['UNSUPPORTED_SOURCE_FEATURE'], reasons: ['Remote access is manual'],
            },
          ],
          decisions: [],
          deployment_ready: false,
        },
        report: {},
        coverage: {},
        validation: {},
        manifest: {},
      }
    }
    if (url === '/api/migration/cisco_asa_to_palo_alto/review') {
      return {
        source_digest: 'sha2',
        deployment_ready: true,
        candidate_commands: ['set vsys vsys1 address LAN ip-netmask 10.0.0.0/24'],
        deployable_commands: ['set vsys vsys1 address LAN ip-netmask 10.0.0.0/24'],
        decisions: {
          decisions: [
            { decision_id: 'd_if2', code: 'MISSING_INTERFACE_MAPPING', severity: 'blocker', source_reference: 'GigabitEthernet0/0.20', reason: 'Unmapped' },
          ],
        },
        plan: {
          scope: { mode: 'single', firewall_mode: 'routed', selected_context: null, available_contexts: [], blocked: false },
          items: [
            {
              item_id: 'addr2', family: 'address', section: 'address', source_references: ['LAN'],
              target_name: 'LAN', target_vsys: 'vsys1', canonical_fields: { 'ip-netmask': '10.0.0.0/24' },
              planning_status: 'supported', target_action: 'create', validation_status: 'verified', dependencies: [], decision_codes: [], reasons: [],
            },
          ],
          decisions: [],
          deployment_ready: true,
        },
        report: {},
        coverage: {},
        validation: {},
        manifest: {},
      }
    }
    if (method === 'POST_BLOB') {
      return new Blob(['ok'])
    }
    throw new Error(`Unexpected call ${method} ${url}`)
  })

  const asaSource = { vendor: 'cisco_asa', source_name: 'asa.cfg', content: 'hostname asa\n' }

  // 1) Multi-context ASA -> FortiGate: initial prepare prompts for source_context choices
  const prepMulti = await adapter.prepareUnifiedMigration('cisco_asa_to_fortigate', asaSource, {})
  assert.equal(prepMulti.fields.length, 1)
  assert.equal(prepMulti.fields[0].key, 'source_context')
  assert.deepEqual(prepMulti.fields[0].choices, ['ctx_a', 'ctx_b'])
  assert.equal(prepMulti.fields[0].value, 'ctx_a')

  // 2) Prepare with selected source_context -> prompts for dotted subinterface mapping
  const prepCtx = await adapter.prepareUnifiedMigration('cisco_asa_to_fortigate', asaSource, { source_context: 'ctx_a' })
  assert.equal(prepCtx.fields.length, 1)
  assert.equal(prepCtx.fields[0].key, 'interface_mapping.GigabitEthernet0/0.20')
  assert.equal(prepCtx.fields[0].sourceName, 'GigabitEthernet0/0.20')
  assert.equal(prepCtx.fields[0].fieldRole, 'target_interface')

  // 3) Convert ASA -> FortiGate preserves dotted interface key verbatim and runs downloads
  const fgRes = await adapter.executeUnifiedConversion(
    'cisco_asa_to_fortigate',
    asaSource,
    prepCtx,
    { source_context: 'ctx_a', 'interface_mapping.GigabitEthernet0/0.20': 'port1.20' },
  )
  assert.equal(fgRes.convertedTotal, 1)
  assert.equal(fgRes.excludedCount, 1)
  assert.equal(fgRes.status, 'PARTIAL')
  assert.equal(fgRes.downloads[0].filename, 'candidate_config_PARTIAL.conf')
  const fgReviewCall = calls.at(-1)
  assert.equal(fgReviewCall.url, '/api/migration/cisco_asa_to_fortigate/review')
  assert.equal(fgReviewCall.body.options.source_context, 'ctx_a')
  assert.equal(fgReviewCall.body.options.interface_mapping['GigabitEthernet0/0.20'], 'port1.20')
  await fgRes.downloads[0].download()
  await fgRes.downloads[1].download()
  assert.equal(calls.at(-2).url, '/api/migration/cisco_asa_to_fortigate/commands')
  assert.equal(calls.at(-1).url, '/api/migration/cisco_asa_to_fortigate/bundle')

  // 4) Prepare & convert ASA -> Palo Alto extracts both interface_mapping and zone_mapping
  const prepPa = await adapter.prepareUnifiedMigration('cisco_asa_to_palo_alto', asaSource, {})
  assert.deepEqual(
    prepPa.fields.map((f) => [f.key, f.fieldRole]),
    [
      ['interface_mapping.GigabitEthernet0/0.20', 'target_interface'],
      ['zone_mapping.GigabitEthernet0/0.20', 'target_zone'],
    ],
  )
  const paRes = await adapter.executeUnifiedConversion(
    'cisco_asa_to_palo_alto',
    asaSource,
    prepPa,
    {
      'interface_mapping.GigabitEthernet0/0.20': 'ethernet1/1.20',
      'zone_mapping.GigabitEthernet0/0.20': 'dmz',
    },
  )
  assert.equal(paRes.status, 'READY')
  assert.equal(paRes.downloads[0].filename, 'deployable_config.set')
  await paRes.downloads[0].download()
  await paRes.downloads[1].download()
  assert.equal(calls.at(-2).url, '/api/migration/cisco_asa_to_palo_alto/commands')
  assert.equal(calls.at(-1).url, '/api/migration/cisco_asa_to_palo_alto/bundle')
})

test('palo_alto_to_fortigate preserves requested prepare options during approve/build and handles empty eligible selection', async () => {
  const calls = []
  const adapter = loadAdapter(async (_method, url, body) => {
    calls.push({ url, body })
    if (url.endsWith('/design/prepare')) {
      return {
        resolved_options: {
          source_scope: 'vsys1',
          vdom: 'root',
          interfaces: { 'ethernet1/1': 'port1' },
          zones: { trust: 'trust' },
          routers: { default: 0 },
          profile: { fortios_version: '7.4.6', operating_mode: 'nat' },
          timezone: '',
          policy_settings: {},
        },
        requirements: { source_scopes: ['vsys1'], decisions: [], findings: [] },
        draft: {
          digest: 'd_match',
          signature: 's1',
          context: {},
          configuration: [
            { key: 'if1', family: 'interface', source_scope: 'vsys1', source_name: 'ethernet1/1', target_name: 'port1', target_vdom: 'root', settings: [], dependencies: [], render_disposition: 'CREATE', blocking_reasons: [] },
          ],
          findings: [],
        },
        proposals: [{ key: 'source_scope', value: 'vsys1' }],
        effective_values: [],
        issues: [],
      }
    }
    if (url.endsWith('/design/approve')) return { approval: { sig: 'ok' } }
    if (url.endsWith('/build')) {
      return {
        artifact: {
          envelope_type: 'fg_migration_artifact_v1',
          artifact_id: 'fg2',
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
  await adapter.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, prepared, {})

  const prepareOpts = calls.find((c) => c.url.endsWith('/design/prepare')).body.options
  const approveOpts = calls.find((c) => c.url.endsWith('/design/approve')).body.options
  const buildOpts = calls.find((c) => c.url.endsWith('/build')).body.options
  assert.deepEqual(approveOpts, prepareOpts)
  assert.deepEqual(buildOpts, prepareOpts)
  assert.equal(approveOpts.source_scope, '')
  assert.deepEqual(approveOpts.profile, {})

  // Empty eligible selection should not call /design/approve
  const blockedCalls = []
  const blockedAdapter = loadAdapter(async (_method, url) => {
    blockedCalls.push(url)
    if (url.endsWith('/design/prepare')) {
      return {
        resolved_options: { source_scope: '', vdom: 'root', interfaces: {}, zones: {}, routers: {}, profile: {}, timezone: '', policy_settings: {} },
        requirements: { source_scopes: ['vsys1', 'vsys2'], decisions: [], findings: [] },
        draft: {
          digest: 'd_empty',
          signature: 's2',
          context: {},
          configuration: [
            { key: 'vpn1', family: 'vpn', source_scope: 'vsys1', source_name: 'ipsec1', target_name: null, target_vdom: 'root', settings: [], dependencies: [], render_disposition: 'MANUAL', blocking_reasons: ['Manual'] },
          ],
          findings: [],
        },
        proposals: [],
        effective_values: [],
        issues: [],
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const blockedPrepared = await blockedAdapter.prepareUnifiedMigration('palo_alto_to_fortigate', { source_text: '<config/>' }, {})
  const blockedResult = await blockedAdapter.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, blockedPrepared, {})
  assert.equal(blockedCalls.length, 1)
  assert.equal(blockedResult.commandCount, 0)
  assert.equal(blockedResult.excludedCount, 1)
  assert.deepEqual(blockedResult.downloads, [])
})

test('cisco_asa_to_cisco_ftd prepares, approves, builds, and provides bundle download', async () => {
  const calls = []
  const items = [
    {
      key: 'address:obj1',
      family: 'address',
      source_scope: 'single',
      source_name: 'WEB_SRV',
      target_name: 'WEB_SRV',
      settings: { fmc_type: 'Host' },
      dependencies: [],
      blockers: [],
      render_disposition: 'CREATE',
    },
  ]
  const adapter = loadAdapter(async (_method, url, body) => {
    calls.push({ url, body })
    if (url === '/api/migration/cisco_asa_to_cisco_ftd/design/prepare') {
      return {
        options: {
          source_context: 'single',
          target_mode: 'new',
          manager_target: '192.0.2.10',
          domain_id: 'e276abec-e0f2-11e3-8169-6d9ed49b625f',
          domain_name: '',
          fmc_api_version: '7.7.0',
          policy_name: 'ASA_Migrated_ACP',
          nat_policy_name: 'ASA_Migrated_NAT',
          target_device_id: '',
          target_device_name: '',
        },
        source_scopes: ['single'],
        draft: { digest: 'asa-ftd-draft-1' },
        requirements: [
          { key: 'manager_target', label: 'Target FMC Hostname or IP', value: '192.0.2.10', choices: [] },
        ],
        report: { items, verification: 'ok', plan_status: 'READY_FOR_REVIEW', findings: [] },
      }
    }
    if (url === '/api/migration/cisco_asa_to_cisco_ftd/design/approve') {
      return { approval: { approval_id: 'app-1' } }
    }
    if (url === '/api/migration/cisco_asa_to_cisco_ftd/build') {
      return {
        artifact: {
          artifact_id: 'art-1',
          files: {
            'cisco_fmc_operations.json': { content: '{"operations":[]}', sha256: 'abc', byte_count: 17 },
          },
          report: { items, verification: 'ok', plan_status: 'READY_FOR_REVIEW', findings: [] },
        },
      }
    }
    throw new Error(`Unexpected URL ${url}`)
  })

  const prepared = await adapter.prepareUnifiedMigration(
    'cisco_asa_to_cisco_ftd',
    { source_text: 'hostname asa-1' },
    { manager_target: '192.0.2.10', domain_id: 'e276abec-e0f2-11e3-8169-6d9ed49b625f' },
  )
  assert.equal(prepared.pairId, 'cisco_asa_to_cisco_ftd')
  assert.equal(prepared.readyCount, 1)

  const result = await adapter.executeUnifiedConversion(
    'cisco_asa_to_cisco_ftd',
    { source_text: 'hostname asa-1' },
    prepared,
    { manager_target: '192.0.2.10', domain_id: 'e276abec-e0f2-11e3-8169-6d9ed49b625f' },
  )
  assert.equal(result.convertedTotal, 1)
  assert.equal(result.downloads[0].filename, 'migration_cisco_asa_to_cisco_ftd_PARTIAL.zip')
  assert.equal(calls.length, 3)
})

test('checkpoint_to_palo_alto and checkpoint_to_fortigate prepare, approve, build, and download', async () => {
  for (const [pairId, ext, fname, zipName] of [
    ['checkpoint_to_palo_alto', '.set', 'palo_alto_config.set', 'migration_checkpoint_to_palo_alto.zip'],
    ['checkpoint_to_fortigate', '.conf', 'fortigate_config.conf', 'migration_checkpoint_to_fortigate.zip'],
  ]) {
    const items = [
      {
        key: 'address:h1',
        family: 'address',
        source_scope: 'Corp',
        source_name: 'srv-1',
        target_name: 'srv-1',
        settings: {},
        dependencies: [],
        blockers: [],
        render_disposition: 'CREATE',
      },
    ]
    const calls = []
    const adapter = loadAdapter(async (_method, url, body) => {
      calls.push({ url, body })
      if (url === `/api/migration/${pairId}/design/prepare`) {
        return {
          options: { source_domain: 'Corp', policy_package: 'Standard', access_layer: 'Network' },
          source_scopes: ['Corp'],
          draft: { digest: `draft-${pairId}` },
          requirements: [],
          report: { items, plan_status: 'READY', findings: [] },
        }
      }
      if (url === `/api/migration/${pairId}/design/approve`) {
        return { approval: { approval_id: 'app-cp' } }
      }
      if (url === `/api/migration/${pairId}/build`) {
        return {
          artifact: {
            artifact_id: 'art-cp',
            command_text: `config ${pairId}`,
            command_count: 1,
            command_sha256: 'abc',
            report: { items, plan_status: 'READY', findings: [] },
          },
        }
      }
      throw new Error(`Unexpected URL ${url}`)
    })
    const prepared = await adapter.prepareUnifiedMigration(pairId, { source_text: '{}' }, {})
    assert.equal(prepared.pairId, pairId)
    const result = await adapter.executeUnifiedConversion(pairId, { source_text: '{}' }, prepared, {})
    assert.equal(result.convertedTotal, 1)
    assert.equal(result.downloads[0].label, `Download ${ext}`)
    assert.equal(result.downloads[0].filename, fname)
    assert.equal(result.downloads[1].filename, zipName)
    assert.equal(calls.length, 3)
  }
})

test('fortigate_to_checkpoint prepares, approves, builds, previews, and exports 3 artifacts', async () => {
  const items = [
    { key: 'obj:h1', family: 'address', source_name: 'srv-1', target_name: 'srv-1', settings: {}, dependencies: [], blockers: [], render_disposition: 'CREATE' },
  ]
  const calls = []
  const adapter = loadAdapter(async (method, url, body) => {
    calls.push({ method, url, body })
    if (url === '/api/migration/fortigate_to_checkpoint/design/prepare') {
      return { options: { target_mode: 'new', management_api_version: '1.8.1' }, source_scopes: ['root'], draft: { digest: 'd-fgcp' }, requirements: [], report: { items, plan_status: 'READY', findings: [] } }
    }
    if (url === '/api/migration/fortigate_to_checkpoint/design/approve') return { approval: { approval_id: 'a-fgcp' } }
    if (url === '/api/migration/fortigate_to_checkpoint/build') return { artifact: { artifact_id: 'art-fgcp', report: { items, plan_status: 'READY', findings: [] } } }
    if (url === '/api/migration/fortigate_to_checkpoint/artifact-preview') {
      return { files: { 'gaia_config.clish': { text: 'set interface eth0' }, 'checkpoint_management.sh': { text: 'mgmt_cli add host' } } }
    }
    if (method === 'POST_BLOB') return new Blob(['ok'])
    throw new Error(`Unexpected URL ${url}`)
  })
  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_checkpoint', { source_text: 'config' }, {})
  assert.equal(prepared.readyCount, 1)
  const result = await adapter.executeUnifiedConversion('fortigate_to_checkpoint', { source_text: 'config' }, prepared, {})
  assert.equal(result.commandCount, 2)
  assert.ok(result.commandPreview.includes('set interface eth0'))
  assert.deepEqual(result.downloads.map((d) => d.filename), ['migration_fortigate_to_checkpoint.zip', 'gaia_config.clish', 'checkpoint_management.sh'])
  await Promise.all(result.downloads.map((d) => d.download()))
  assert.equal(calls.filter((c) => c.method === 'POST_BLOB').length, 3)
})

test('palo_alto_to_juniper_srx and palo_alto_to_cisco_asa prepare, approve, build, and download', async () => {
  for (const [pairId, ext, fname, zipName] of [
    ['palo_alto_to_juniper_srx', '.set', 'srx_config.set', 'migration_palo_alto_to_juniper_srx.zip'],
    ['palo_alto_to_cisco_asa', '.cfg', 'asa_config.cfg', 'migration_palo_alto_to_cisco_asa.zip'],
  ]) {
    const items = [
      { key: 'address:h1', family: 'address', source_name: 'srv-1', target_name: 'srv-1', settings: {}, dependencies: [], blockers: [], render_disposition: 'CREATE' },
    ]
    const calls = []
    const adapter = loadAdapter(async (method, url, body) => {
      calls.push({ method, url, body })
      if (url === `/api/migration/${pairId}/design/prepare`) {
        return {
          options: { source_scope: 'vsys1' },
          source_scopes: ['vsys1'],
          draft: { digest: `d-${pairId}` },
          requirements: { decisions: [{ key: 'interfaces.ethernet1/1', family: 'interface', source_name: 'ethernet1/1', mode: 'AUTO', value: 'eth1' }] },
          report: { items, plan_status: 'READY', coverage: { manual_records: 0 }, findings: [] },
        }
      }
      if (url === `/api/migration/${pairId}/design/approve`) return { approval: { approval_id: `app-${pairId}` } }
      if (url === `/api/migration/${pairId}/build`) {
        return { artifact: { artifact_id: `art-${pairId}`, command_text: `cmd ${pairId}`, command_count: 1, report: { items, plan_status: 'READY', findings: [] } } }
      }
      if (method === 'POST_BLOB') return new Blob(['ok'])
      throw new Error(`Unexpected URL ${url}`)
    })
    const prepared = await adapter.prepareUnifiedMigration(pairId, { source_text: '<config/>' }, {})
    assert.equal(prepared.fields.length, 0)
    assert.equal(prepared.readyCount, 1)
    const result = await adapter.executeUnifiedConversion(pairId, { source_text: '<config/>' }, prepared, {})
    assert.equal(result.convertedTotal, 1)
    assert.equal(result.downloads[0].label, `Download ${ext}`)
    assert.equal(result.downloads[0].filename, fname)
    assert.equal(result.downloads[1].filename, zipName)
    await result.downloads[0].download()
    await result.downloads[1].download()
    assert.equal(calls.length, 5)
  }
})

test('palo_alto_to_checkpoint and palo_alto_to_cisco_ftd prepare, approve, build, and bundle download', async () => {
  for (const [pairId, zipName] of [
    ['palo_alto_to_checkpoint', 'migration_palo_alto_to_checkpoint.zip'],
    ['palo_alto_to_cisco_ftd', 'migration_palo_alto_to_cisco_ftd.zip'],
  ]) {
    const items = [
      { key: 'address:h1', family: 'address', source_name: 'srv-1', target_name: 'srv-1', settings: {}, dependencies: [], blockers: [], render_disposition: 'CREATE' },
    ]
    const calls = []
    const adapter = loadAdapter(async (method, url, body) => {
      calls.push({ method, url, body })
      if (url === `/api/migration/${pairId}/design/prepare`) {
        return { options: { target_mode: 'new' }, source_scopes: ['vsys1'], draft: { digest: `d-${pairId}` }, requirements: [], report: { items, plan_status: 'READY', findings: [] } }
      }
      if (url === `/api/migration/${pairId}/design/approve`) return { approval: { approval_id: `app-${pairId}` } }
      if (url === `/api/migration/${pairId}/build`) {
        return { artifact: { artifact_id: `art-${pairId}`, files: { 'output.json': { content: '{"ok":true}', sha256: 'abc', byte_count: 11 } }, report: { items, plan_status: 'READY', findings: [] } } }
      }
      if (method === 'POST_BLOB') return new Blob(['ok'])
      throw new Error(`Unexpected URL ${url}`)
    })
    const prepared = await adapter.prepareUnifiedMigration(pairId, { source_text: '<config/>' }, {})
    assert.equal(prepared.readyCount, 1)
    const result = await adapter.executeUnifiedConversion(pairId, { source_text: '<config/>' }, prepared, {})
    assert.equal(result.commandCount, 1)
    assert.equal(result.downloads[0].filename, zipName)
    await result.downloads[0].download()
    assert.equal(calls.length, 4)
  }
})

test('backend catalog filters unsupported pairs and preserves destination limits', () => {
  const { availableMigrationPairs, partialExportFilename } = loadModuleGraph('src/features/migration/adapters/registry.ts')
  const pair = { pair_id: 'palo_alto_to_fortigate', source_vendor: 'palo_alto', target_vendor: 'fortigate', export_available: true, destination_aware_available: true, supported_target_versions: ['7.4.6'] }
  assert.equal(availableMigrationPairs([pair], 'palo_alto').length, 1)
  assert.equal(availableMigrationPairs([pair], 'palo_alto')[0].targetUploadAvailable, true)
  assert.equal(availableMigrationPairs([{ ...pair, export_available: false }], 'palo_alto').length, 0)
  assert.equal(availableMigrationPairs([pair], 'checkpoint').length, 0)
  assert.equal(partialExportFilename('candidate.conf'), 'candidate_PARTIAL.conf')
  assert.equal(partialExportFilename('candidate_PARTIAL.conf'), 'candidate_PARTIAL.conf')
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

test('destination contracts require explicit completeness and keep management scopes distinct', () => {
  const { destinationSettings, destinationProfile } = loadModuleGraph('src/features/migration/destinationProfiles.ts')
  const srx = destinationSettings('palo_alto_to_juniper_srx', 'root', [], '', '')
  assert.deepEqual(srx.metadata.complete_families, [])
  assert.equal(srx.values.target_context, 'root')
  assert.throws(() => destinationSettings('palo_alto_to_juniper_srx', 'root', ['schedules'], '', ''))
  assert.ok(destinationProfile('fortigate_to_juniper_srx').families.includes('schedules'))
  assert.throws(() => destinationSettings('palo_alto_to_cisco_ftd', 'Global', [], 'manager', 'invalid'))
  const cp = destinationSettings('fortigate_to_checkpoint', 'Domain-A', ['objects'], 'manager', '')
  assert.equal(cp.values.target_mode, 'existing')
  assert.equal(cp.values.management_domain, 'Domain-A')
})

test('selective scope expands dependencies and entire approval groups without accepting blocked siblings', () => {
  const { expandGenericDispositionSelection } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const rows = [
    { key:'a', family:'address', dependencies:[], render_disposition:'CREATE' },
    { key:'p', family:'policy', dependencies:['a'], render_disposition:'CREATE', approval_group:'traffic' },
    { key:'n', family:'nat', dependencies:['a'], render_disposition:'CREATE', approval_group:'traffic' },
    { key:'s', family:'service', dependencies:[], render_disposition:'CREATE' },
  ]
  assert.deepEqual(expandGenericDispositionSelection(rows, ['Policies']), ['a','p','n'])
  assert.deepEqual(expandGenericDispositionSelection(rows.map(row => row.key === 'n' ? {...row, blockers:['unproven']} : row)), ['a','s'])
  assert.throws(() => expandGenericDispositionSelection(rows.map(row => row.key === 'n' ? {...row, blockers:['unproven']} : row), ['Policies']))
})

test('mapping proposals are pair-bound, allowlisted and cannot import approvals or unknown keys', () => {
  const { buildMappingDocument, importMappingDocument } = loadModuleGraph('src/features/migration/migrationMappingDocument.ts')
  const fields = [{key:'interfaces.wan1',groupKind:'mapping',fieldRole:'target_interface'},{key:'secret',groupKind:'mapping',fieldRole:'target_interface'},{key:'source_scope',groupKind:'global',fieldRole:'value'}]
  const file = buildMappingDocument('palo_alto_to_fortigate', fields, {'interfaces.wan1':'port2',secret:'hidden',source_scope:'vsys1'})
  assert.ok(!file.includes('hidden'))
  assert.deepEqual(importMappingDocument(file, 'palo_alto_to_fortigate', fields).values, {'interfaces.wan1':'port2'})
  assert.throws(() => importMappingDocument(file, 'fortigate_to_palo_alto', fields))
  const injected = JSON.stringify({...JSON.parse(file), mappings:{'interfaces.wan1':'port3','__proto__.polluted':'yes','source_scope':'other'}})
  const imported = importMappingDocument(injected, 'palo_alto_to_fortigate', fields)
  assert.deepEqual(imported.values, {'interfaces.wan1':'port3'})
  assert.equal(imported.ignored, 2)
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


test('FortiGate real decision IDs become typed option paths without losing dotted names', () => {
  const { fortigateTargetFields, buildFortigateTargetOptions } = loadModuleGraph('src/features/migration/adapters/fortigateTargetOptions.ts')
  const req = (scope, kind, name, field) => ({ key: JSON.stringify([scope, kind, name, field]), source_vdom: scope, source_kind: kind, source_name: name, target_field: field, label: field })
  const base = { source_vdom: 'root', interfaces: {}, nat_evidence: {} }
  const fields = fortigateTargetFields('asa', [
    req('root', 'interface', 'vlan.10', 'asa_interface'), req('other', 'interface', 'port2', 'asa_interface'),
    { ...req('root', 'nat', '42', 'nat_return_routing'), key: '["root","nat","42"]' },
  ], {}, base)
  assert.equal(fields.length, 4)
  assert.ok(fields.every(f => f.required === false && f.autoSuggest === false))
  const values = Object.fromEntries(fields.map(f => [f.key, ({ target_interface: 'GigabitEthernet0/1.10', nameif: 'inside', security_level: '100', value: 'false' })[f.fieldRole]]))
  assert.deepEqual(buildFortigateTargetOptions('asa', base, values), {
    source_vdom: 'root', interfaces: { root: { 'vlan.10': { interface: 'GigabitEthernet0/1.10', nameif: 'inside', security_level: 100 } } },
    nat_evidence: { '["root","nat","42"]': { return_routing_confirmed: false } },
  })
  delete values[fields.find(f => f.fieldRole === 'security_level').key]
  assert.deepEqual(buildFortigateTargetOptions('asa', base, values).interfaces, { root: {} })
  const srxBase = { source_vdom: 'root', interfaces: {}, zones: {}, interface_zones: {} }
  const srxFields = fortigateTargetFields('srx', [
    req('root', 'interface', 'port.10', 'target_interface'), req('root', 'interface', 'port.10', 'target_zone'), req('root', 'zone', 'LAN', 'target_zone'), req('other', 'interface', 'port2', 'target_interface'),
  ], {}, srxBase)
  assert.equal(srxFields.length, 4)
  const srxValues = Object.fromEntries(srxFields.map(f => [f.key, f.fieldRole === 'target_interface' ? 'ge-0/0/1' : f.fieldRole === 'unit' ? '10' : f.sourceName === 'LAN' ? 'lan' : 'inside']))
  assert.deepEqual(buildFortigateTargetOptions('srx', srxBase, srxValues), {
    source_vdom: 'root', interfaces: { root: { 'port.10': { target_interface: 'ge-0/0/1', unit: 10 } } }, zones: { root: { LAN: 'lan' } }, interface_zones: { root: { 'port.10': 'inside' } },
  })
  const cpFields = fortigateTargetFields('checkpoint', ['source_vdom', 'install_on'].map(field => ({ key: 'checkpoint:' + field, source_kind: 'target', target_field: field, label: field })), {}, {})
  assert.deepEqual(cpFields.map(f => f.key), ['source_vdom', 'install_on'])
  assert.deepEqual(buildFortigateTargetOptions('checkpoint', { target_mode: 'existing', install_on: [] }, { source_vdom: 'root', install_on: 'gw1, gw2' }), { target_mode: 'existing', source_vdom: 'root', install_on: ['gw1', 'gw2'] })
})

test('FortiGate ASA/SRX/Check Point approve and build using normalized prepared options and exclude blockers', async () => {
  for (const [pair, expected] of [
    ['fortigate_to_cisco_asa', { source_vdom: 'root', interfaces: { root: { 'port.10': { interface: 'GigabitEthernet0/1.10', nameif: 'inside', security_level: 100 } } } }],
    ['fortigate_to_juniper_srx', { source_vdom: 'root', interfaces: { root: { 'port.10': { target_interface: 'ge-0/0/1', unit: 10 } } } }],
    ['fortigate_to_checkpoint', { source_vdom: 'root', target_mode: 'new', management_api_version: '1.8.1', policy_package: 'fg-root' }],
  ]) {
    const items = [
      { key: 'address', family: 'address', source_name: 'host', target_name: 'host', settings: {}, dependencies: [], blockers: [], render_disposition: 'CREATE' },
      { key: 'blocked', family: 'interface', source_name: 'port2', target_name: '', settings: {}, dependencies: [], blockers: ['MISSING_MAPPING'], render_disposition: 'BLOCK' },
    ]
    const adapter = loadAdapter(async (_method, url, body) => {
      if (url.endsWith('/design/prepare')) return { options: expected, draft: { digest: 'draft' }, requirements: [], report: { items, plan_status: 'PARTIAL', findings: [] } }
      if (url.endsWith('/design/approve')) { assert.deepEqual(body.options, expected); assert.deepEqual(body.selected_items, ['address']); return { approval: { digest: 'approved' } } }
      if (url.endsWith('/build')) { assert.deepEqual(body.options, expected); return { artifact: { command_count: 1, report: { items, plan_status: 'PARTIAL', findings: [] } } } }
      if (url.endsWith('/command-preview')) return { text: 'candidate' }
      if (url.endsWith('/artifact-preview')) return { files: { 'gaia_config.clish': { text: 'candidate' } } }
      throw new Error('Unexpected URL ' + url)
    })
    const prepared = await adapter.prepareUnifiedMigration(pair, { source_text: 'config' }, {})
    const result = await adapter.executeUnifiedConversion(pair, { source_text: 'config' }, prepared, {})
    assert.equal(result.status, 'PARTIAL')
    assert.ok(result.downloads.length)
  }
})


test('coverage review accepts unnamed inventory rows and count-only reports without inventing records', () => {
  const { coverageReviewRows, buildCommandTextConversionResult } = loadModuleGraph('src/features/migration/adapters/normalization.ts')
  const record = { source_vdom: null, source_scope: 'global', source_path: 'system global', source_name: null, status: 'UNSUPPORTED' }
  const rows = coverageReviewRows({ records: [record] })
  assert.equal(rows.length, 1)
  assert.equal(rows[0].source_name, 'system global')
  assert.equal(record.source_name, null)
  assert.deepEqual(coverageReviewRows({ manual_records: 2 }), [])
  const result = buildCommandTextConversionResult('palo_alto_to_cisco_asa', 'ASA', { coverage: { manual_records: 2 }, plan_status: 'PARTIAL' }, 0, '', [])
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
