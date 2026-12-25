import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as presentation from '../../../src/features/report/reportPresentation.ts'
import { createHookHarness, createSharedVite, loadCjs, loadSourceReport, nodes } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
before(() => vite.beforeHook())
after(() => vite.afterHook())

test('Overview stays idle and loads rows only when selected', async () => {
  const harness = createHookHarness()
  const requests = []
  const audits = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async (...args) => { audits.push(args); return null },
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const data = {
    vendor: 'palo_alto', source_evidence: { source_name: 'report.xml' },
    deferred_sections: { addresses: 1, source_inventory: 1, policies: 1 },
    sections: { addresses: [], source_inventory: [], policies: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  assert.equal(render('Overview').some((node) => node.type === 'LoadingState'), false)
  assert.equal(requests.length, 0)
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.equal(requests.length, 0)
  assert.equal(audits.length, 0)
  assert.equal(render('Objects').some((node) => node.type === 'LoadingState'), true)
  assert.equal(requests.length, 1)

  requests[0].resolve({ rows: [{ name: 'address-1' }] })
  await Promise.resolve()
  await Promise.resolve()
  const objects = render('Objects')
  assert.equal(objects.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'address-1')
  assert.equal(requests.length, 1)
})

test('new deferred sections load only on selection and reuse canonical rows', async () => {
  const { canFetchDeferredSection, isDeferredVendor } = await import('../../../src/features/report/types.ts')
  for (const [vendor, keys] of [
    ['fortigate', ['address_groups', 'services']],
    ['palo_alto', ['unresolved_references']],
    ['cisco_ftd', [
      'policies', 'intrusion_policies', 'network_analysis_policies', 'variable_sets',
      'dns_policies', 'file_policies', 'decryption_policies', 'security_intelligence_policies',
      'access_control_policies', 'prefilter_policies', 'prefilter_rules', 'identity_policies',
      'realms', 'url_categories', 'security_zones', 'ra_vpn_policies',
      'ra_vpn_connection_profiles', 'group_policies', 'ike_policies', 'ipsec_proposals',
      'access_control_logging_settings', 'fmc_coverage',
    'vpn_policy_settings', 'network_discovery', 'rule_classifications', 'external_ca_metadata', 'file_lists', 'geolocation_configuration', 'url_reputation', 'unresolved_references', 'generated_objects',
      'inspection_policies', 'security_intelligence', 'url_objects', 'archived_vpn_evidence',
      'archived_ha_evidence', 'archived_interface_evidence', 'system_settings',
    ]],
  ]) {
    const harness = createHookHarness()
    const requests = []
    const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
      react: harness.hooks,
      '../../source/types': {},
      '../../source/sourceApi': {
        getEvidenceIdentity: () => 'fixture-source',
        fetchOverviewAssessment: async () => ({ exposure: [] }),
        fetchPreviewSection: (_vendor, _source, section) =>
          new Promise(resolve => requests.push({ section, resolve })),
      },
      '../presentation/sectionGrouping': presentation,
      '../presentation/systemOverview': { isLifecycleCardData: () => false },
      '../reportFormatting': presentation,
      '../types': { canFetchDeferredSection, isDeferredVendor },
    })
    const data = {
      vendor, source_evidence: { source_name: 'fixture' },
      deferred_sections: Object.fromEntries(keys.map(key => [key, 1])),
      sections: vendor === 'cisco_ftd' ? {} : Object.fromEntries(keys.map(key => [key, []])),
    }
    const group = vendor === 'fortigate' ? 'Objects' : 'Diagnostics & Coverage'
    function render(activeSection, key) {
      harness.resetCursor()
      const report = hook.useReportSections(data, activeSection)
      hook.useDeferredSectionLoader({
        data, sourceIdentity: report.sourceIdentity, activeSection,
        activeObjectSection: key, sections: report.sections,
        sectionResults: report.sectionResults, setSectionState: report.setSectionState,
      })
      harness.flushEffects()
      return report
    }
    render('Overview', keys[0])
    assert.equal(requests.length, 0)
    for (const key of keys) {
      render(group, key)
      const request = requests.at(-1)
      assert.equal(request.section, key)
      request.resolve({ rows: key === 'unresolved_references' ? ['missing object'] : [{ name: key }] })
      await Promise.resolve()
      await Promise.resolve()
      const loaded = render(group, key).sectionResults[key]
      assert.equal(loaded.length, 1)
      assert.equal(loaded[0]['Source section'], key)
      if (key === 'unresolved_references') assert.equal(loaded[0].value, 'missing object')
      else assert.equal(loaded[0].name, key)
    }
    render(group, keys[0])
    assert.deepEqual(requests.map(item => item.section), keys)
  }
})

test('rapid navigation reuses pending section loads and invalidates them on evidence changes', async () => {
  const harness = createHookHarness()
  const requests = []
  const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/types': {},
    '../../source/sourceApi': {
      getEvidenceIdentity: (_source, digest, evidenceId) => [digest, evidenceId].join(':'),
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise(resolve => requests.push({ section, signal: options.signal, evidenceId: options.evidenceId, resolve })),
    },
    '../presentation/sectionGrouping': presentation,
    '../presentation/systemOverview': { isLifecycleCardData: () => false },
    '../reportFormatting': presentation,
    '../types': {
      canFetchDeferredSection: () => true,
      isDeferredVendor: () => true,
    },
  })
  let data = {
    vendor: 'fortigate', source_digest: 'digest', evidence_id: 'complete',
    source_evidence: { source_name: 'fixture.conf' },
    deferred_sections: { addresses: 1, policies: 1 }, sections: { addresses: [], policies: [] },
  }
  function render(key) {
    harness.resetCursor()
    const report = hook.useReportSections(data, 'Objects')
    hook.useDeferredSectionLoader({
      data, sourceIdentity: report.sourceIdentity, activeSection: 'Objects',
      activeObjectSection: key, sections: report.sections,
      sectionResults: report.sectionResults, setSectionState: report.setSectionState,
    })
    harness.flushEffects()
    return report
  }
  render('addresses')
  render('policies')
  render('addresses')
  assert.deepEqual(requests.map(item => item.section), ['addresses', 'policies'])
  assert.ok(requests.every(item => !item.signal.aborted))
  data = { ...data, evidence_id: 'partial' }
  render('addresses')
  assert.ok(requests.slice(0, 2).every(item => item.signal.aborted))
  assert.equal(requests[2].evidenceId, 'partial')
  requests[0].resolve({ rows: [{ name: 'stale' }] })
  requests[1].resolve({ rows: [{ name: 'stale policy' }] })
  requests[2].resolve({ rows: [{ name: 'current' }] })
  await Promise.resolve()
  await Promise.resolve()
  const result = render('addresses')
  assert.equal(result.sectionResults.addresses[0].name, 'current')
  assert.equal(result.sectionResults.addresses[0]['Source section'], 'addresses')
  assert.equal(result.sectionResults.policies, undefined)
})

test('small loaded sections remain cached beyond the old five-section cap', async () => {
  const harness = createHookHarness()
  const requests = []
  const sourceApi = {
    getEvidenceIdentity: () => 'fixture-source',
    fetchPreviewSection: (_vendor, _source, section) =>
      new Promise((resolve) => requests.push({ section, resolve })),
  }
  const reportTypes = {
    canFetchDeferredSection: (_vendor, section) => section !== 'not-fetchable',
    isDeferredVendor: (vendor) => vendor === 'juniper_srx',
  }
  const hook = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/types': {},
    '../../source/sourceApi': sourceApi,
    '../presentation/sectionGrouping': presentation,
    '../presentation/systemOverview': { isLifecycleCardData: () => false },
    '../reportFormatting': presentation,
    '../types': reportTypes,
  })
  const keys = ['addresses', 'source_inventory', 'address_groups', 'policies', 'effective_objects', 'inheritance']
  const data = {
    vendor: 'juniper_srx',
    source_evidence: { source_name: 'fixture.conf' },
    deferred_sections: Object.fromEntries(keys.map((key) => [key, 5_000])),
    sections: {},
  }
  function render(activeObjectSection) {
    harness.resetCursor()
    const report = hook.useReportSections(data, 'Objects')
    hook.useDeferredSectionLoader({
      data,
      sourceIdentity: report.sourceIdentity,
      activeSection: 'Objects',
      activeObjectSection,
      sections: report.sections,
      sectionResults: report.sectionResults,
      setSectionState: report.setSectionState,
    })
    harness.flushEffects()
    return report
  }

  for (const key of keys) {
    render(key)
    const request = requests.findLast((item) => item.section === key && !item.done)
    assert.ok(request, `expected ${key} to load when selected`)
    request.done = true
    request.resolve({ rows: [{ name: key }] })
    await Promise.resolve()
    await Promise.resolve()
  }

  assert.equal(render('inheritance').sectionResults.addresses[0].name, 'addresses')
  assert.equal(requests.length, keys.length)
  render('addresses')
  assert.equal(requests.length, keys.length)
})

test('active deferred tab loads on demand and source changes abort stale requests', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const initial = { vendor: 'palo_alto', source_evidence: { source_name: 'first.xml' }, deferred_sections: { addresses: 1, source_inventory: 1, policies: 1, nat: 1 }, sections: { addresses: [], source_inventory: [], policies: [], nat: [] } }
  const replacement = { ...initial, source_evidence: { source_name: 'second.xml' } }
  function render(data) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
    harness.flushEffects()
    return tree
  }
  render(initial)
  assert.deepEqual(requests.map(({ section }) => section), ['addresses'])
  render(replacement)
  assert.equal(requests.slice(0, 1).every(({ signal }) => signal.aborted), true)
  assert.deepEqual(requests.slice(1).map(({ section }) => section), ['addresses'])
  requests[0].resolve({ rows: [{ name: 'stale-address' }] })
  await Promise.resolve()
  const next = render(replacement)
  assert.notEqual(next.find((node) => node.type?.name === 'SourceRowsTable')?.props.rows[0]?.name, 'stale-address')
  assert.equal(requests.length, 2)
})

test('cached and uncached workspaces stay idle until a section or audit is requested', async (t) => {
  const harness = createHookHarness()
  const auditRequests = []
  const sectionRequests = []
  const frames = new Map()
  let frameId = 0
  globalThis.requestAnimationFrame = (callback) => { frames.set(++frameId, callback); return frameId }
  globalThis.cancelAnimationFrame = (id) => frames.delete(id)
  t.after(() => {
    delete globalThis.requestAnimationFrame
    delete globalThis.cancelAnimationFrame
  })

  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: (_vendor, source, { signal }) =>
        new Promise((resolve) => auditRequests.push({ source, signal, resolve })),
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => sectionRequests.push({ section, signal: options?.signal, resolve })),
    },
    './SecurityAuditPanel': { PublicExposureCard: 'PublicExposureCard', SecurityAuditPanel: 'SecurityAuditPanel' },
  } })

  let uncachedData = {
    vendor: 'palo_alto',
    analysis_cached: false,
    source_evidence: { source_name: 'uncached.xml' },
    deferred_sections: { addresses: 5, source_inventory: 5, policies: 5 },
    sections: { addresses: [], source_inventory: [], policies: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data: uncachedData, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  render('Overview')
  await new Promise((resolve) => setTimeout(resolve, 0))
  assert.equal(frames.size, 0)
  assert.equal(auditRequests.length, 0)
  assert.equal(sectionRequests.length, 0)
  uncachedData = { ...uncachedData, analysis_cached: true }
  render('Overview')
  await new Promise(resolve => setTimeout(resolve, 550))
  assert.equal(auditRequests.length, 0)
  assert.equal(sectionRequests.length, 0)

  render('Objects')
  assert.deepEqual(sectionRequests.map(({ section }) => section), ['addresses'])

  render('Security Audit')
  assert.equal(auditRequests.length, 1)
})

test('FortiGate enables deferred policies fetch while keeping Overview NAT and policy counts', async () => {
  const { canFetchDeferredSection } = await import('../../../src/features/report/types.ts')
  assert.equal(canFetchDeferredSection('fortigate', 'policies'), true)
  assert.equal(canFetchDeferredSection('palo_alto', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_asa', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'policies'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'addresses'), true)
  assert.equal(canFetchDeferredSection('cisco_ftd', 'address_groups'), true)
  assert.equal(canFetchDeferredSection('checkpoint', 'policies'), true)
  assert.equal(canFetchDeferredSection('checkpoint', 'addresses'), true)
  assert.equal(canFetchDeferredSection('cisco_asa', 'nat'), false)

  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchSecurityAudit: async () => null,
      fetchPreviewSection: (_vendor, _source, section, options) =>
        new Promise((resolve) => requests.push({ section, resolve, signal: options?.signal })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const data = {
    vendor: 'fortigate',
    source_evidence: { source_name: 'fgt.conf' },
    summary: { objects: { addresses: 2, address_groups: 0, services: 1, service_groups: 0, policies: 1, interfaces: 1 }, records: 4 },
    deferred_sections: { addresses: 2, policies: 1, source_inventory: 4 },
    sections: { addresses: [], policies: [], nat: [{ policy_id: 1, vdom: 'root' }], source_inventory: [] },
  }
  function render(activeSection) {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection, exportStatus: '' }))
    harness.flushEffects()
    return tree
  }

  const overviewText = render('Overview')
  assert.equal(overviewText.some((node) => node.type === 'LoadingState'), false)
  assert.ok(overviewText.some(node => node.props?.className === 'ui-kv-grid ui-kv-grid-bordered fw-summary-strip'))
  assert.ok(overviewText.some(node => node.type === 'button' && node.props?.className?.includes('fw-summary-tile') && typeof node.props.onClick === 'function'))
  render('Policies & NAT')
  assert.equal(requests.some((item) => item.section === 'policies'), true)
  requests.find((item) => item.section === 'policies').resolve({
    rows: [{ policy_id: 1, name: 'allow-web', vdom: 'root', action: 'accept' }],
  })
  await Promise.resolve()
  const policiesView = render('Policies & NAT')
  assert.equal(policiesView.find((node) => node.type?.name === 'SourceRowsTable').props.rows[0].name, 'allow-web')
})


test('large deferred address sections load directly into a complete shared table', async () => {
  const harness = createHookHarness()
  const requests = []
  const { SourceReport } = loadSourceReport(harness.hooks, { overrides: {
    '../source/sourceApi': {
      fetchPreviewSection: (_vendor, _source, section) => new Promise(resolve => requests.push({ section, resolve })),
    },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
  } })
  const count = 7759
  const data = { vendor: 'cisco_ftd', source_evidence: { source_name: 'archive.tar', format: 'fmc-backup-session-v1' },
    sections: { addresses: [] }, deferred_sections: { addresses: count } }
  const render = () => {
    harness.resetCursor()
    const tree = nodes(SourceReport({ data, activeSection: 'Objects', exportStatus: '' }))
    harness.flushEffects()
    return tree
  }
  render()
  assert.deepEqual(requests.map(request => request.section), ['addresses'])
  requests[0].resolve({ rows: Array.from({ length: count }, (_, index) => ({ name: 'host-' + index, type: 'Host', value: '192.0.2.1' })) })
  await Promise.resolve()
  await Promise.resolve()
  const tree = render()
  const table = tree.find(node => node.type?.name === 'SourceRowsTable')
  assert.equal(table.props.rows.length, count)
  const bar = tree.find(node => node.type?.name === 'ObjectFilterBar')
  const rendered = nodes(bar.type(bar.props))
  assert.ok(JSON.stringify(rendered).includes('All (7,759)'))
  assert.ok(!JSON.stringify(rendered).includes('15,518'))
  assert.equal(requests.length, 1)
})


test('FMC enables shared overview and on-demand security audit, not PM lookup', async () => {
  const harness = createHookHarness()
  const calls = []
  const overview = { exposure: [], exposure_coverage: 'unavailable', posture: {} }
  const { useReportSections } = loadCjs('../src/features/report/hooks/useReportSections.ts', {
    react: harness.hooks,
    '../../source/sourceApi': {
      getEvidenceIdentity: () => 'fmc-revision',
      fetchOverviewAssessment: async (vendor, evidence) => { calls.push(['overview', vendor, evidence]); return overview },
      fetchSecurityAudit: async (vendor, evidence) => { calls.push(['audit', vendor, evidence]); return null },
    },
    '../presentation/sectionGrouping': presentation,
    '../presentation/systemOverview': presentation,
    '../reportFormatting': await import('../../../src/features/report/reportFormatting.ts'),
    '../types': await import('../../../src/features/report/types.ts'),
  })
  const evidence = { format: 'fmc-backup-session-v1', backup_id: 'archive', backup_revision_token: 'revision' }
  const data = { vendor: 'cisco_ftd', source_evidence: evidence, sections: {} }
  const render = section => {
    harness.resetCursor()
    const result = useReportSections(data, section, 'summary')
    harness.flushEffects()
    return result
  }
  let state = render('Overview')
  assert.equal(state.supportsSecurityAudit, true)
  assert.equal(state.supportsPmLookup, false)
  assert.equal(state.supportsDiagnosticTools, false)
  assert.deepEqual(calls, [['overview', 'cisco_ftd', evidence]])
  await Promise.resolve()
  state = render('Overview')
  assert.equal(state.overviewData, overview)
  render('Security Audit')
  assert.deepEqual(calls, [['overview', 'cisco_ftd', evidence], ['audit', 'cisco_ftd', evidence]])
})
