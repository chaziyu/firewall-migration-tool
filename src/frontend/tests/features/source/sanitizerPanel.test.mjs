import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

test('ConfigurationSanitizerPanel renders Mode 1 and Mode 2 options for loaded config', async () => {
  const { ConfigurationSanitizerPanel } = await vite.load(
    '/src/features/sanitizer/ConfigurationSanitizerPanel.tsx',
  )
  const html = renderToStaticMarkup(
    createElement(ConfigurationSanitizerPanel, {
      vendor: 'fortigate',
      sourceEvidence: { vendor: 'fortigate', source_text: 'config system global\nend', source_name: 'fw.conf' },
      currentFilename: 'fw.conf',
    }),
  )
  assert.ok(html.includes('Configuration Sanitizer'))
  assert.ok(html.includes('Mode 1'))
  assert.ok(html.includes('Mode 2'))
  assert.ok(html.includes('fw.conf'))
})

test('ConfigurationSanitizerPanel renders standalone upload mode when no sourceEvidence is loaded', async () => {
  const { ConfigurationSanitizerPanel } = await vite.load(
    '/src/features/sanitizer/ConfigurationSanitizerPanel.tsx',
  )
  const html = renderToStaticMarkup(
    createElement(ConfigurationSanitizerPanel, {}),
  )
  assert.ok(!html.includes('Sanitize firewall configurations'))
  assert.ok(!html.includes('Sanitize firewall configurations'))
  assert.ok(html.includes('Drop a configuration file here'))
  assert.ok(html.includes('Mode 1'))
  assert.ok(html.includes('Mode 2'))
})

test('DataTable renders RedactionRow category, original, and replacement values via cellText', async () => {
  const { DataTable } = await vite.load('/src/components/common/DataTable.tsx')
  const html = renderToStaticMarkup(
    createElement(DataTable, {
      columns: [
        { key: 'category', label: 'Category', cellText: (row) => row.category },
        { key: 'original', label: 'Original', mono: true, cellText: (row) => row.original },
        { key: 'replacement', label: 'Replacement', mono: true, cellText: (row) => row.replacement },
      ],
      rows: [{ category: 'Public Ips', original: '203.0.113.10', replacement: '198.51.100.1' }],
      rowKey: (row, idx) => `${row.category}:${row.original}:${idx}`,
    }),
  )
  assert.ok(html.includes('Public Ips'))
  assert.ok(html.includes('203.0.113.10'))
  assert.ok(html.includes('198.51.100.1'))
})
