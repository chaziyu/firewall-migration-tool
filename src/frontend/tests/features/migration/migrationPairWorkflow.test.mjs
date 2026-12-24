import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

import { ROOT, loadModuleGraph, loadAdapter, mockBackendRecommendations } from './migrationWorkflowFixtures.mjs'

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
