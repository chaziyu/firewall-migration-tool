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
    '../../components/templates': { FilterToolbar: 'FilterToolbar', TabBar: 'TabBar', ReportTableLayout: loadCjs('../src/components/templates/ReportTableLayout.tsx', { 'react/jsx-runtime': jsxRuntime }).ReportTableLayout },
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
  assert.match(publicExposureHtml, /data-shared-table="true" data-table-layout="flow"/)
  assert.ok(publicExposureHtml.includes('aria-label="Public management exposure findings"'))
  for (const label of ['Severity', 'Interface', 'IP', 'Management Services', 'Restrictions &amp; Notes']) {
    assert.ok(publicExposureHtml.includes(`Resize ${label} column`), label)
  }
  assert.ok(publicExposureHtml.includes('do not confirm Internet reachability'))
  assert.ok(!publicExposureHtml.includes('Test Reachability'))
  assert.ok(publicExposureHtml.includes('local/desktop mode only'))
  const localExposureHtml = renderExposure(true)
  assert.match(localExposureHtml, /class="ui-section-header"/)
  assert.match(localExposureHtml, /class="ui-section-title">Public Management Exposure \(1\)/)
  assert.match(localExposureHtml, /class="ui-section-actions"><button[^>]*class="secondary-button button-compact"[^>]*>Test Reachability<\/button>/)
  assert.ok(!localExposureHtml.includes('local/desktop mode only'))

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
  assert.ok(auditHtml.includes('Rule &amp; Object Hygiene'))
  assert.ok(auditHtml.includes('R10 WAN'))
  assert.ok(!auditHtml.includes('vpn.example.test'), 'Inactive certificate table is not mounted')
  assert.equal((auditHtml.match(/<table /g) ?? []).length, 1)
  assert.ok(auditHtml.includes('1 of 1 rows'))
  assert.ok(auditHtml.includes('Resize Finding column'))
  assert.ok(auditHtml.includes('View details for Overly Permissive ANY-ANY Allow Rules'))

  const populatedHygieneAudit = {
    ...SAMPLE_AUDIT,
    inbound_nat_risks: [
      { severity: 'High', name: 'nat-one', vdom: 'root', interface: 'wan1', ip: '192.0.2.1', mapped_ip: '10.0.0.1', mapping: 'DNAT', services: 'ALL', policies: '1', note: 'Candidate' },
      { severity: 'Medium', name: 'nat-two', vdom: 'branch', interface: 'wan2', ip: '192.0.2.2', mapped_ip: '10.0.0.2', mapping: 'DNAT', services: 'HTTPS', policies: '2', note: 'Candidate' },
    ],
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
  const csvExports = []
  const { SecurityAuditPanel: StatefulAuditPanel } = loadCjs('../src/features/report/SecurityAuditPanel.tsx', {
    react: auditHooks,
    'react/jsx-runtime': jsxRuntime,
    '../source/sourceApi': {},
    './presentation/columns': { ...presentation, downloadCsvRows: (...args) => csvExports.push(args) },
    './presentation/securityAudit': await vite.load('/src/features/report/presentation/securityAudit.ts'),
    './components/PublicExposureCard': { PublicExposureCard },
    './AuditRecordTable': await vite.load('/src/features/report/AuditRecordTable.tsx'),
    './reportFormatting': await vite.load('/src/features/report/reportFormatting.ts'),
    '../../components/common/Button': await vite.load('/src/components/common/Button.tsx'),
    '../../components/common/ErrorBanner': await vite.load('/src/components/common/ErrorBanner.tsx'),
    '../../components/common/LoadingState': await vite.load('/src/components/common/LoadingState.tsx'),
    '../../components/templates/TabBar': await vite.load('/src/components/templates/TabBar.tsx'),
    '../../components/templates/ReportTableLayout': await vite.load('/src/components/templates/ReportTableLayout.tsx'),
    '../../components/templates/FilterToolbar': await vite.load('/src/components/templates/FilterToolbar.tsx'),
    '../../components/templates/ToolbarDisclosure': await vite.load('/src/components/templates/ToolbarDisclosure.tsx'),
  })
  const auditProps = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, initialAudit: populatedHygieneAudit }
  function renderAuditTree() {
    resetAuditCursor()
    return StatefulAuditPanel(auditProps)
  }
  const toolbarNodes = tree => {
    const base = nodes(tree)
    return [...base, ...base.flatMap(node => [...nodes(node.props?.filters), ...nodes(node.props?.actions)])]
  }
  const control = (tree, ariaLabel) => toolbarNodes(tree).find(node => node.props?.ariaLabel === ariaLabel)
  const search = (tree, placeholder) => nodes(tree).find(node => node.props?.placeholder === placeholder)
  const select = (tree, label) => toolbarNodes(tree).find(node => node.type === 'select' && node.props['aria-label'] === label)
  let auditTree = renderAuditTree()
  control(auditTree, 'Security Audit subsections').props.onChange('certificates')
  auditTree = renderAuditTree()
  let certHtml = renderToStaticMarkup(auditTree)
  assert.ok(certHtml.includes('Flagged (1)'))
  assert.ok(!certHtml.includes('audit-toolbar-row'))
  assert.ok(!certHtml.includes('audit-card-sub'))
  assert.ok(certHtml.includes('Columns (8)'))
  assert.ok(certHtml.includes('vpn.example.test'))
  assert.ok(!certHtml.includes('valid.example.test'))
  assert.ok(certHtml.includes('1 of 2 rows'))
  assert.ok(certHtml.includes('Resize Name column'))
  assert.equal((certHtml.match(/<table /g) ?? []).length, 1)
  select(auditTree, 'Certificate view').props.onChange({ target: { value: 'all' } })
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
  assert.ok(!hygieneHtml.includes('audit-card-sub'))
  assert.ok(hygieneHtml.includes('Hygiene severity'))
  assert.ok(hygieneHtml.includes('data-report-categories="true"'))
  const categoryRow = nodes(auditTree).find(node => node.props?.['data-report-categories'] === 'true')
  assert.ok(categoryRow, 'Category controls have an independent row')
  assert.ok(nodes(categoryRow).some(node => node.props?.ariaLabel === 'Rule hygiene views'))
  assert.ok(!nodes(search(auditTree, 'Filter hygiene issues…').props.filters).some(node => node.props?.ariaLabel === 'Rule hygiene views'))
  assert.ok(hygieneHtml.indexOf('data-report-categories="true"') < hygieneHtml.indexOf('Filter hygiene issues'))
  assert.ok(hygieneHtml.includes('Unused Objects (2)'))
  assert.ok(hygieneHtml.includes('Cleanup CLI'))
  assert.ok(hygieneHtml.includes('Filter hygiene issues'))
  assert.equal((hygieneHtml.match(/<table /g) ?? []).length, 1)
  control(auditTree, 'Rule hygiene views').props.onChange('unused')
  auditTree = renderAuditTree()
  const unusedHtml = renderToStaticMarkup(auditTree)
  assert.ok(unusedHtml.includes('old_host'))
  assert.ok(unusedHtml.indexOf('data-report-categories="true"') < unusedHtml.indexOf('Filter unused objects'))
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

  control(auditTree, 'Security Audit subsections').props.onChange('inbound-nat')
  auditTree = renderAuditTree()
  assert.ok(search(auditTree, 'Filter inbound NAT risks…'))
  assert.ok(renderToStaticMarkup(auditTree).includes('not confirmed listening services'))
  select(auditTree, 'Inbound NAT scope').props.onChange({ target: { value: 'branch' } })
  auditTree = renderAuditTree()
  const natHtml = renderToStaticMarkup(auditTree)
  assert.ok(natHtml.includes('nat-two'))
  assert.ok(!natHtml.includes('nat-one'))
  assert.ok(natHtml.includes('1 of 2 rows'))
  assert.ok(!natHtml.includes('audit-card-sub'))
  const csv = toolbarNodes(auditTree).find(node => node.props?.children === 'CSV' && typeof node.props.onClick === 'function')
  assert.ok(csv)
  csv.props.onClick()
  assert.equal(csvExports.at(-1)[1].length, 1)
  assert.equal(csvExports.at(-1)[1][0].name, 'nat-two')
  const columnControl = toolbarNodes(auditTree).find(node => node.type === 'label' && nodes(node).some(child => child.type === 'input') && node.props.children.includes('External IP'))
  assert.ok(columnControl)
  nodes(columnControl).find(node => node.type === 'input').props.onChange({ target: { checked: false } })
  auditTree = renderAuditTree()
  const compactNatHtml = renderToStaticMarkup(auditTree)
  assert.ok(compactNatHtml.includes('Columns (9)'))
  assert.ok(!compactNatHtml.includes('Resize External IP column'))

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
      '../../components/common/PropertyTable': { PropertyTable: 'PropertyTable' },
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

test('AuditRecordTable opens an inspector with full untruncated evidence', async () => {
  const harness = createHookHarness()
  const { AuditRecordTable } = loadCjs('../src/features/report/AuditRecordTable.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/DataTable': await vite.load('/src/components/common/DataTable.tsx'),
    '../../components/common/Button': await vite.load('/src/components/common/Button.tsx'),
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

test('public exposure renders probe results using the same resizable flow DataTable', async () => {
  const { hooks, resetCursor } = createHookHarness()
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const { PublicExposureCard } = loadCjs('../src/features/report/components/PublicExposureCard.tsx', {
    react: hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../source/sourceApi': {
      probePublicExposure: async () => ({
        vendor: 'fortigate', open_count: 1, total: 1,
        results: [{ interface: 'wan1', ip: '192.0.2.1', port: 8443, protocol: 'HTTPS', config_severity: 'Critical', status: 'open', detail: 'TCP Open' }],
      }),
    },
    '../../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../../components/common/Button': { Button: 'Button' },
    '../../../components/common/SectionHeader': { SectionHeader: 'SectionHeader' },
    '../../../components/common/DataTable': { DataTable },
  })
  const props = { vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' }, audit: SAMPLE_AUDIT, liveDeviceAccess: true }
  const render = () => {
    resetCursor()
    return nodes(PublicExposureCard(props))
  }
  const initial = render()
  const header = initial.find(node => node.type === 'SectionHeader')
  assert.ok(header?.props.actions)
  header.props.actions.props.onClick()
  await new Promise(resolve => setImmediate(resolve))
  const tables = render().filter(node => node.type === DataTable)
  assert.equal(tables.length, 2)
  for (const table of tables) {
    assert.equal(table.props.layout, 'flow')
    assert.equal(table.props.resizable, true)
  }
  const html = renderToStaticMarkup(createElement(DataTable, tables[1].props))
  assert.ok(html.includes('aria-label="Live reachability results"'))
  for (const label of ['Interface', 'Public IP', 'Protocol / Port', 'Config Severity', 'Live Reachability']) {
    assert.ok(html.includes(`Resize ${label} column`), label)
  }
  assert.ok(html.includes('HTTPS (8443)'))
  assert.ok(html.includes('TCP Open'))
  assert.ok(html.includes('inventory-tone-deny'))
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


test('audit finding previews expose multiple affected objects using shared table wrapping', async () => {
  const { SecurityAuditPanel } = await vite.load('/src/features/report/SecurityAuditPanel.tsx')
  const finding = { ...SAMPLE_AUDIT.quick_audit.findings[0], count: 4,
    affected_items: ['Policy alpha', 'Policy beta', 'Policy gamma', 'Policy delta'] }
  const initialAudit = { ...SAMPLE_AUDIT, quick_audit: { ...SAMPLE_AUDIT.quick_audit, findings: [finding] } }
  const html = renderToStaticMarkup(createElement(SecurityAuditPanel, {
    vendor: 'fortigate', sourceEvidence: { vendor: 'fortigate', source_text: '' },
    liveDeviceAccess: false, initialAudit,
  }))
  assert.ok(html.includes('Policy alpha, Policy beta, Policy gamma, Policy delta'))
  assert.ok(!html.includes('(+3 more)'))
  const css = readFileSync(new URL('../../../src/features/report/SecurityAuditPanel.css', import.meta.url), 'utf8')
  assert.doesNotMatch(css, /audit-finding-preview|audit-record-link/)
})
