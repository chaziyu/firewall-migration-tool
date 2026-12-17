import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

test('ConfigurationSanitizerPanel renders Secrets only and Full anonymization options for loaded config', async () => {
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
  assert.ok(html.includes('Secrets only'))
  assert.ok(html.includes('Full anonymization'))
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
  assert.ok(html.includes('Secrets only'))
  assert.ok(html.includes('Full anonymization'))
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

test('sanitizer preview hides raw original and unchanged lines, filenames and hunk context', async () => {
  const { safeDiffLine } = await vite.load('/src/features/sanitizer/sanitizerPresentation.ts')
  assert.equal(safeDiffLine('--- customer.conf'), '--- Original configuration')
  assert.equal(safeDiffLine('+++ customer_sanitized.conf'), '+++ Sanitized configuration')
  assert.equal(safeDiffLine('- set passphrase ENC example-secret'), '− [Original line hidden]')
  assert.equal(safeDiffLine(' unchanged original identifier'), '  [Context hidden]')
  assert.equal(safeDiffLine('@@ -1,2 +1,2 @@ customer-name'), '@@ -1,2 +1,2 @@')
  assert.equal(safeDiffLine('+ set hostname "FW-SANITIZED-01"'), '+ set hostname "FW-SANITIZED-01"')
})

test('full anonymization exports use neutral names while secrets-only names remain unchanged', async () => {
  const { exportFilename } = await vite.load('/src/features/sanitizer/sanitizerPresentation.ts')
  for (const [vendor, ext] of [['fortigate', '.conf'], ['cisco_asa', '.cfg'], ['palo_alto', '.xml']]) {
    const result = { vendor, mode: 'full_anonymize', output_filename: 'customer_sanitized' + ext }
    assert.equal(exportFilename(result), 'config_sanitized' + ext)
    assert.equal(exportFilename({ ...result, mode: 'secrets_only' }), result.output_filename)
  }
})
