import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

test('PortableCliPanel renders compact selection controls for loaded FortiGate config', async () => {
  const { PortableCliPanel } = await vite.load('/src/features/portableCli/PortableCliPanel.tsx')
  const html = renderToStaticMarkup(
    createElement(PortableCliPanel, {
      vendor: 'fortigate',
      sourceEvidence: { vendor: 'fortigate', source_text: 'config system global\nend', source_name: 'edge.conf' },
      currentFilename: 'edge.conf',
    }),
  )
  assert.ok(!html.includes('fw-landing-eyebrow'))
  assert.ok(html.includes('Extract FortiGate CLI'))
  assert.ok(html.includes('Use loaded FortiGate config (edge.conf)'))
  assert.ok(html.includes('Objects'))
  assert.ok(html.includes('Policies &amp; NAT'))
  assert.ok(html.includes('Interfaces &amp; Zones'))
  assert.ok(html.includes('System, HA &amp; Admin'))
  assert.ok(html.includes('Comment as # [SET MANUALLY]'))
})

test('PortableCliPanel renders standalone upload mode when no config is loaded', async () => {
  const { PortableCliPanel } = await vite.load('/src/features/portableCli/PortableCliPanel.tsx')
  const html = renderToStaticMarkup(createElement(PortableCliPanel, {}))
  assert.ok(!html.includes('fw-landing-eyebrow'))
  assert.ok(html.includes('Drop a FortiGate configuration file here'))
  assert.ok(html.includes('Generate CLI'))
})

test('Portable CLI setup presents category table, native presets, and source-discovery explanation', async () => {
  const { PortableCliPanel } = await vite.load('/src/features/portableCli/PortableCliPanel.tsx')
  const html = renderToStaticMarkup(createElement(PortableCliPanel, {}))
  assert.ok(html.includes('<table'))
  assert.ok(html.includes('Recommended'))
  assert.ok(html.includes('4 of 9 categories selected'))
  assert.ok(html.includes('Entry counts and source-specific options become available after the first generation.'))
  assert.ok(html.includes('Advanced options'))
})

test('Portable CLI results render only the active category and keep combined CLI separate', async () => {
  const { PortableCliResults } = await vite.load('/src/features/portableCli/components/PortableCliResults.tsx')
  const result = {
    blocks: [
      { id: 'objects', label: 'Objects', risk: 'safe', entry_count: 1, line_count: 2, secret_count: 0, cli_text: 'OBJECT_BLOCK\nend' },
      { id: 'policies', label: 'Policies', risk: 'warn', entry_count: 1, line_count: 2, secret_count: 0, cli_text: 'POLICY_BLOCK\nend' },
    ],
    combined_cli: 'OBJECT_BLOCK\nend\nPOLICY_BLOCK\nend',
    combined_line_count: 4,
    skipped_secrets: [],
    warnings: ['Verify target interfaces'],
  }
  const props = { result, onTabChange() {}, onCopy() {}, onDownload() {} }
  const parts = renderToStaticMarkup(createElement(PortableCliResults, { ...props, activeTab: 'parts' }))
  assert.ok(parts.includes('OBJECT_BLOCK'))
  assert.ok(!parts.includes('POLICY_BLOCK'))
  assert.ok(parts.includes('By Category'))
  assert.ok(parts.includes('Verify target interfaces'))
  assert.ok(parts.includes('Copy All CLI'))
  assert.ok(parts.includes('Review 1 compatibility warning(s)'))
  assert.ok(parts.includes('CLI generation summary'))
  assert.ok(parts.includes('4 total lines'))
  const combined = renderToStaticMarkup(createElement(PortableCliResults, { ...props, activeTab: 'combined' }))
  assert.ok(combined.includes('OBJECT_BLOCK') && combined.includes('POLICY_BLOCK'))
  const secrets = renderToStaticMarkup(createElement(PortableCliResults, { ...props, activeTab: 'secrets' }))
  assert.ok(secrets.includes('No guarded secret fields were reported'))
  assert.ok(!secrets.includes('OBJECT_BLOCK'))
})

test('tool result header retains a usable inline fallback outside the app shell', async () => {
  const { ToolResultHeader } = await vite.load('/src/components/layout/ToolResultHeader.tsx')
  const html = renderToStaticMarkup(createElement(ToolResultHeader, { filename: 'example.conf', onEdit() {}, onBack() {} }))
  assert.ok(html.includes('example.conf'))
  assert.ok(html.includes('Edit settings'))
  assert.ok(html.includes('Back to Read Config'))
})
