import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

import { ROOT, loadModuleGraph, loadAdapter, mockBackendRecommendations } from './migrationWorkflowFixtures.mjs'

test('UNIFIED_PAIR_CATALOG covers all 6 directional migration pairs', () => {
  const adapter = loadAdapter(async () => ({}))
  assert.equal(adapter.UNIFIED_PAIR_CATALOG.length, 6)
  const ids = new Set(adapter.UNIFIED_PAIR_CATALOG.map((p) => p.id))
  assert.ok(adapter.UNIFIED_PAIR_CATALOG.every(p => ['fortigate', 'palo_alto'].includes(p.targetVendor)))
  for (const expected of [
    'fortigate_to_palo_alto',
    'palo_alto_to_fortigate',
    'cisco_asa_to_fortigate',
    'cisco_asa_to_palo_alto',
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
            { decision_key: 'd_auto', source_vdom: 'root', source_kind: 'vdom', source_name: 'root', target_field: 'vsys', proposed_value: 'vsys1', status: 'READY', dependencies: [] },
            { decision_key: 'd_standalone', source_vdom: 'root', source_kind: 'interface', source_name: 'wan1', target_field: 'target_zone', proposed_value: 'wan1', status: 'READY', dependencies: [] },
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
    if (url === '/api/migration/design/generate') {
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
  assert.equal(prepared.fields.length, 2)
  assert.deepEqual(prepared.fields.map(row => row.value), ['vsys1', 'wan1'])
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
  const approveCall = calls.find((c) => c.url === '/api/migration/design/generate')
  assert.ok(approveCall)
  assert.deepEqual(approveCall.body.source, { source_text: 'config' })
  assert.equal(approveCall.body.workflow_mode, undefined)
  assert.equal(approveCall.body.reference_role, undefined)
  assert.ok(approveCall.body.selected_groups.includes('d_auto'))
  assert.ok(approveCall.body.selected_groups.includes('d_standalone'))
  assert.ok(!approveCall.body.selected_groups.includes('d_unsupported'))
  assert.ok(approveCall.body.selected_groups.includes('item:addr1'))
  assert.ok(approveCall.body.selected_groups.includes('item:pol1'))
  assert.equal(approveCall.body.draft, undefined)
  assert.equal(calls[0].body.compact_review, undefined)
  assert.ok(!calls.some(c => c.url === '/api/migration/recommendations'))
  assert.equal(approveCall.body.decision_document, undefined)
  assert.equal(approveCall.body.draft_digest, 'dig1')
  assert.ok(!calls.some((c) => c.url === '/api/migrate' || c.url === '/api/migration/design/approve'))
})

test('fortigate_to_palo_alto uses only reviewed mappings and never guesses unresolved values', async () => {
  const adapter = loadAdapter(async (_method, url) => {
    if (url !== '/api/migration/design/prepare') throw new Error(`Unexpected URL ${url}`)
    const row = (key, kind, name, field, proposed_value, status = 'READY') => ({
      decision_key: key, source_vdom: 'root', source_kind: kind, source_name: name,
      target_field: field, proposed_value, status, dependencies: [],
    })
    return {
      draft: {
        digest: 'dig2',
        context: { overrides: {}, service_names: {}, conversion_settings: {} },
        decisions: [
          row('root:interface:port1:target_interface', 'interface', 'port1', 'target_interface', 'ethernet1/1'),
          row('root:interface:port1:target_zone', 'interface', 'port1', 'target_zone', 'port1'),
          row('root:interface:wan1:target_interface', 'interface', 'wan1', 'target_interface', null, 'NEEDS_INPUT'),
          row('root:interface:ssl.root:target_interface', 'interface', 'ssl.root', 'target_interface', null, 'UNSUPPORTED'),
          row('root:vdom:root:virtual_router', 'vdom', 'root', 'virtual_router', 'vr-root'),
          row('["root","vdom","root","vsys"]', 'vdom', 'root', 'vsys', 'vsys1'),
        ],
        configuration: [],
      },
    }
  })
  const prepared = await adapter.prepareUnifiedMigration('fortigate_to_palo_alto', { source_text: 'config' }, {})
  const byKey = Object.fromEntries(prepared.fields.map(f => [f.key, f]))
  assert.equal(byKey['root:interface:port1:target_interface'].value, 'ethernet1/1')
  assert.equal(byKey['root:interface:port1:target_zone'].value, 'port1')
  assert.equal(byKey['root:interface:wan1:target_interface'].value, '')
  assert.equal(byKey['root:interface:wan1:target_interface'].autoFilled, false)
  assert.equal(byKey['root:interface:ssl.root:target_interface'], undefined)
  assert.equal(byKey['root:vdom:root:virtual_router'].value, 'vr-root')
  assert.equal(byKey['["root","vdom","root","vsys"]'].value, 'vsys1')
  const grouped = adapter.groupUnifiedFields(prepared.fields)
  assert.equal(grouped.globalFields.length, 2)
  assert.equal(grouped.mappingRows.length, 2)
  assert.equal(grouped.mappingRows.find(row => row.sourceName === 'port1').fields.target_interface.value, 'ethernet1/1')
})

test('palo_alto_to_fortigate prepares source-only mappings and generates selected dependencies', async () => {
  const calls = []
  const rows = [
    { key: 'addr', family: 'address', source_name: 'net', dependencies: [], render_disposition: 'CREATE', blocking_reasons: [] },
    { key: 'if1', family: 'interface', source_name: 'ethernet1/1', dependencies: ['addr'], render_disposition: 'CONFIGURE', blocking_reasons: [] },
    { key: 'reuse', family: 'zone', source_name: 'trust', dependencies: [], render_disposition: 'REUSE', blocking_reasons: [] },
  ]
  const adapter = loadAdapter(async (_method, url, body) => {
    calls.push({ url, body })
    if (url.endsWith('/design/prepare')) return { draft: {
      digest: 'd1', configuration: rows,
      decisions: [{ key: 'interfaces:ethernet1/1', label: 'Interface', value: 'port1' },
        { key: 'vdom', label: 'VDOM', value: 'root' }],
    } }
    if (url.endsWith('/design/generate')) return { artifact: {
      artifact_id: 'fg1', commands: ['config system interface'], command_count: 1, expires_at: 9999999999,
      report: { plan_status: 'READY', items: rows },
    } }
    if (url.endsWith('/commands')) return new Blob(['config system interface'])
    throw new Error('Unexpected URL ' + url)
  })
  const prepared = await adapter.prepareUnifiedMigration('palo_alto_to_fortigate', { source_text: '<config/>' }, {})
  assert.equal(prepared.fields[0].key, 'interfaces:ethernet1/1')
  assert.equal(prepared.fields[0].value, 'port1')
  assert.equal(prepared.fields[0].groupKind, 'mapping')
  assert.equal(prepared.fields[0].sourceName, 'ethernet1/1')
  const result = await adapter.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, prepared, {})
  assert.equal(result.status, 'READY')
  assert.equal(result.convertedTotal, 3)
  assert.equal(result.downloads[0].filename, 'fortigate_config.conf')
  assert.deepEqual(calls[1].body.selected_groups.sort(), ['addr', 'if1', 'reuse'])
  assert.equal(calls[1].body.draft_digest, 'd1')
  await result.downloads[0].download()
  assert.ok(calls.at(-1).url.endsWith('/commands'))
  assert.equal(calls.at(-1).body.source.source_text, '<config/>')
})

test('cisco_asa_to_fortigate and cisco_asa_to_palo_alto prepare, preserve dotted subinterfaces, extract multi-context choices, and download', async () => {
  const calls = []
  const adapter = loadAdapter(async (method, url, body) => {
    calls.push({ method, url, body })
    if (url === '/api/migration/cisco_asa_to_fortigate/design/prepare') {
      const opts = body.options ?? {}
      if (!opts.source_context) {
        return {
          source_digest: 'sha1',
          draft: {
            digest: 'draft-fg-multi',
            pair_id: 'cisco_asa_to_fortigate',
            source_digest: 'sha1',
            planning_scope: body.planning_scope ?? 'full',
            selected_context: null,
            available_contexts: ['ctx_a', 'ctx_b'],
            source_mode: 'multiple',
            scope_blocked: true,
            configuration: [],
            decisions: [
              { decision_id: 'd_ctx', code: 'SOURCE_CONTEXT_REQUIRED', severity: 'blocker', source_reference: 'multi_context_system', reason: 'Select context' },
            ],
            findings: [],
          },
        }
      }
      return {
        source_digest: 'sha1',
        draft: {
          digest: 'draft-fg-ctx',
          pair_id: 'cisco_asa_to_fortigate',
          source_digest: 'sha1',
          planning_scope: body.planning_scope ?? 'full',
          selected_context: 'ctx_a',
          available_contexts: ['ctx_a', 'ctx_b'],
          source_mode: 'multiple',
          scope_blocked: false,
          configuration: [
            {
              key: 'addr1', item_id: 'addr1', family: 'address', section: 'firewall address',
              source_references: ['LAN'], source_context: 'ctx_a', target_name: 'LAN', target_scope: 'root',
              render_disposition: 'CREATE', planning_status: 'supported', target_action: 'create',
              validation_status: 'unverified', dependencies: [], semantic_dependencies: [],
              decision_codes: [], reasons: [], blockers: [], warnings: [],
            },
            {
              key: 'vpn1', item_id: 'vpn1', family: 'vpn', section: 'vpn ipsec',
              source_references: ['RA_VPN'], source_context: 'ctx_a', target_name: null, target_scope: 'root',
              render_disposition: 'BLOCK', planning_status: 'manual_required', target_action: 'none',
              validation_status: 'blocked', dependencies: [], semantic_dependencies: [],
              decision_codes: ['UNSUPPORTED_SOURCE_FEATURE'], reasons: ['Remote access is manual'],
              blockers: ['UNSUPPORTED_SOURCE_FEATURE'], warnings: [],
            },
          ],
          decisions: [],
          findings: [],
          suggestions: { interfaces: [{ name: 'GigabitEthernet0/0.20', nameif: 'GigabitEthernet0/0.20' }] },
        },
      }
    }
    if (url === '/api/migration/cisco_asa_to_fortigate/design/generate') {
      return {
        artifact: {
          artifact_id: 'art-fg',
          commands: ['config firewall address', '  edit "LAN"', '  next', 'end'],
          command_count: 4,
          command_sha256: 'abc',
          is_partial: true,
          expires_at: Math.floor(Date.now() / 1000) + 1200,
          report: { plan_status: 'PARTIAL', command_count: 4, command_sha256: 'abc' },
        },
      }
    }
    if (url === '/api/migration/cisco_asa_to_palo_alto/design/prepare') {
      return {
        source_digest: 'sha2',
        draft: {
          digest: 'draft-pa',
          pair_id: 'cisco_asa_to_palo_alto',
          source_digest: 'sha2',
          planning_scope: body.planning_scope ?? 'full',
          selected_context: null,
          available_contexts: [],
          source_mode: 'single',
          scope_blocked: false,
          configuration: [
            {
              key: 'addr2', item_id: 'addr2', family: 'address', section: 'address',
              source_references: ['LAN'], target_name: 'LAN', target_scope: 'vsys1',
              render_disposition: 'CREATE', planning_status: 'supported', target_action: 'create',
              validation_status: 'unverified', dependencies: [], semantic_dependencies: [],
              decision_codes: [], reasons: [], blockers: [], warnings: [],
            },
          ],
          decisions: [],
          findings: [],
          suggestions: { interfaces: [{ name: 'GigabitEthernet0/0.20', nameif: 'GigabitEthernet0/0.20' }] },
        },
      }
    }
    if (url === '/api/migration/cisco_asa_to_palo_alto/design/generate') {
      return {
        artifact: {
          artifact_id: 'art-pa',
          commands: ['set vsys vsys1 address LAN ip-netmask 10.0.0.0/24'],
          command_count: 1,
          command_sha256: 'def',
          is_partial: false,
          expires_at: Math.floor(Date.now() / 1000) + 1200,
          report: { plan_status: 'READY', command_count: 1, command_sha256: 'def' },
        },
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
  const ctxField = prepMulti.fields.find((f) => f.key === 'source_context')
  assert.ok(ctxField)
  assert.deepEqual(ctxField.choices, ['ctx_a', 'ctx_b'])

  // 2) Prepare with selected source_context -> prompts for dotted subinterface mapping
  const prepCtx = await adapter.prepareUnifiedMigration('cisco_asa_to_fortigate', asaSource, { source_context: 'ctx_a' })
  const dottedField = prepCtx.fields.find((f) => f.key === 'interface_mapping.GigabitEthernet0/0.20')
  assert.ok(dottedField)
  assert.equal(dottedField.sourceName, 'GigabitEthernet0/0.20')
  assert.equal(dottedField.fieldRole, 'target_interface')

  // 3) Generate ASA -> FortiGate reuses prepared draft and runs downloads
  const fgRes = await adapter.executeUnifiedConversion(
    'cisco_asa_to_fortigate',
    asaSource,
    prepCtx,
    { source_context: 'ctx_a', 'interface_mapping.GigabitEthernet0/0.20': 'port1.20' },
  )
  assert.equal(fgRes.convertedTotal, 1)
  assert.equal(fgRes.excludedCount, 1)
  assert.equal(fgRes.status, 'PARTIAL')
  assert.equal(fgRes.downloads[0].filename, 'fortigate_config_PARTIAL.conf')
  const fgGenCall = calls.at(-1)
  assert.equal(fgGenCall.url, '/api/migration/cisco_asa_to_fortigate/design/generate')
  assert.deepEqual(fgGenCall.body.selected_groups, ['addr1'])
  await fgRes.downloads[0].download()
  await fgRes.downloads[1].download()
  assert.equal(calls.at(-2).url, '/api/migration/cisco_asa_to_fortigate/commands')
  assert.equal(calls.at(-1).url, '/api/migration/cisco_asa_to_fortigate/bundle')

  // 4) Prepare & generate ASA -> Palo Alto extracts both interface_mapping and zone_mapping
  const prepPa = await adapter.prepareUnifiedMigration('cisco_asa_to_palo_alto', asaSource, {})
  assert.deepEqual(
    prepPa.fields.filter((f) => f.groupKind === 'mapping').map((f) => [f.key, f.fieldRole]),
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
  assert.equal(paRes.downloads[0].filename, 'palo_alto_config.set')
  await paRes.downloads[0].download()
  await paRes.downloads[1].download()
  assert.equal(calls.at(-2).url, '/api/migration/cisco_asa_to_palo_alto/commands')
  assert.equal(calls.at(-1).url, '/api/migration/cisco_asa_to_palo_alto/bundle')
})

test('palo_alto_to_fortigate retains scope and options for generation and skips empty selections', async () => {
  const calls = []
  const rows = [{ key: 'a', family: 'address', source_name: 'a', dependencies: [], render_disposition: 'CREATE', blocking_reasons: [] }]
  const adapter = loadAdapter(async (_method, url, body) => {
    calls.push({ url, body })
    if (url.endsWith('/design/prepare')) return { draft: { digest: 'd', decisions: [], configuration: rows } }
    if (url.endsWith('/design/generate')) return { artifact: {
      commands: ['config firewall address'], command_count: 1, report: { plan_status: 'PARTIAL', items: rows },
    } }
    throw new Error('Unexpected URL ' + url)
  })
  const values = { __planning_scope: 'addresses', source_scope: 'vsys1', 'routers:default': '0' }
  const prepared = await adapter.prepareUnifiedMigration('palo_alto_to_fortigate', { source_text: '<config/>' }, values)
  await adapter.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, prepared, values)
  assert.equal(calls[0].body.planning_scope, 'addresses')
  assert.deepEqual(calls[0].body.options, { source_scope: 'vsys1', routers: { default: 0 } })
  assert.deepEqual(calls[1].body.options, calls[0].body.options)
  assert.equal(calls[1].body.planning_scope, 'addresses')
  const blocked = loadAdapter(async (_method, url) => {
    assert.ok(url.endsWith('/design/prepare'))
    return { draft: { digest: 'empty', decisions: [], configuration: [
      { key: 'v', family: 'vpn', dependencies: [], render_disposition: 'BLOCK', blocking_reasons: ['Manual'] },
    ] } }
  })
  const state = await blocked.prepareUnifiedMigration('palo_alto_to_fortigate', { source_text: '<config/>' }, {})
  const result = await blocked.executeUnifiedConversion('palo_alto_to_fortigate', { source_text: '<config/>' }, state, {})
  assert.equal(result.commandCount, 0)
  assert.deepEqual(result.downloads, [])
})

test('checkpoint_to_palo_alto and checkpoint_to_fortigate prepare and generate once', async () => {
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
        return { draft: { digest: `draft-${pairId}`, configuration: items, decisions: [], findings: [] } }
      }
      if (url === `/api/migration/${pairId}/design/generate`) {
        assert.equal(body.draft_digest, `draft-${pairId}`)
        assert.deepEqual(body.selected_groups, ['address:h1'])
        return { artifact: { artifact_id: 'art-cp', commands: [`config ${pairId}`], command_count: 1,
          report: { items, plan_status: 'READY' } } }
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
    assert.equal(calls.length, 2)
  }
})

