import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import * as jsxRuntime from 'react/jsx-runtime'
import { createHookHarness, loadCjs, nodes, createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

test('ConfigurationSanitizerPanel renders all three compact presets for loaded config', async () => {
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
  for (const label of ['Secrets Only', 'Identifiers', 'Full Anonymization']) assert.ok(html.includes('>' + label + '<'))
  assert.ok(!html.includes('Advanced options'))
  assert.ok(!html.includes('Additional keywords'))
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
  for (const label of ['Secrets Only', 'Identifiers', 'Full Anonymization']) assert.ok(html.includes('>' + label + '<'))
  assert.ok(!html.includes('Advanced options'))
  assert.ok(!html.includes('Additional keywords'))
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

test('identity and full exports use neutral names while secrets names remain unchanged', async () => {
  const { exportFilename } = await vite.load('/src/features/sanitizer/sanitizerPresentation.ts')
  for (const [vendor, ext] of [['fortigate', '.conf'], ['cisco_asa', '.cfg'], ['palo_alto', '.xml']]) {
    const result = { vendor, mode: 'full_anonymize', output_filename: 'customer_sanitized' + ext }
    assert.equal(exportFilename(result), 'config_sanitized' + ext)
    assert.equal(exportFilename({ ...result, mode: 'identifiers_only' }), 'config_sanitized' + ext)
    assert.equal(exportFilename({ ...result, mode: 'secrets_only' }), result.output_filename)
  }
})

test('three modes submit fixed cumulative coverage options', async () => {
  const { SANITIZE_MODES, sanitizePresetOptions, sanitizeModeLabel } = await vite.load('/src/features/sanitizer/sanitizerPresentation.ts')
  assert.deepEqual(SANITIZE_MODES.map(item => item.label), ['Secrets Only', 'Identifiers', 'Full Anonymization'])
  assert.deepEqual(sanitizePresetOptions('secrets_only', 'Acme'), { mode: 'secrets_only', shift_private_ips: false, mask_comments: false, custom_keywords: '' })
  assert.deepEqual(sanitizePresetOptions('identifiers_only', 'Acme'), { mode: 'identifiers_only', shift_private_ips: false, mask_comments: true, custom_keywords: 'Acme' })
  assert.deepEqual(sanitizePresetOptions('full_anonymize', 'Acme'), { mode: 'full_anonymize', shift_private_ips: true, mask_comments: true, custom_keywords: 'Acme' })
  assert.equal(sanitizeModeLabel('identifiers_only'), 'Identifiers')
})


test('sanitizer automatically processes uploads and mode changes using original file, with conditional mapping tab', async () => {
  const harness = createHookHarness()
  const calls = []
  const presets = loadCjs('../src/features/sanitizer/sanitizerPresentation.ts', {})
  const { ConfigurationSanitizerPanel } = loadCjs('../src/features/sanitizer/ConfigurationSanitizerPanel.tsx', {
    react: harness.hooks,
    'react/jsx-runtime': jsxRuntime,
    '../../components/common/ErrorBanner': { ErrorBanner: 'ErrorBanner' },
    '../../components/common/LoadingState': { LoadingState: 'LoadingState' },
    '../../components/common/Button': { Button: 'Button' },
    '../../components/common/DataTable': { DataTable: 'DataTable' },
    '../../components/common/Toast': { Toast: 'Toast' },
    '../../components/layout/ToolResultHeader': { ToolResultHeader: 'ToolResultHeader' },
    '../../components/templates/ToolbarDisclosure': { ToolbarDisclosure: 'ToolbarDisclosure' },
    '../../components/templates': { FilterToolbar: 'FilterToolbar', TabBar: 'TabBar' },
    '../../platform/desktop/files': {},
    '../source/FileUpload': { FileUpload: 'FileUpload' },
    '../report/presentation/columns': {},
    '../chat/workspaceChatContext': { useToolChatSnapshot() {} },
    './sanitizerPresentation': presets,
    '../source/sourceApi': {
      async sanitizeUploadedConfig(file, options) {
        calls.push({ file, options })
        return { vendor: 'fortigate', mode: options.mode, filename: file.name,
          sanitized_text: 'end', diff_lines: [], total_lines: 1, warnings: [], parser_valid: true,
          counts: { secrets: 1, certificates: 0, public_ips: 0, private_ips: 0, hostnames: 0, domains: 0, serials: 0, comments: 0, keywords: 0 },
          mapping: options.mode === 'secrets_only' ? {} : { hostnames: { original: 'DEVICE-001' } } }
      },
    },
  })
  const render = () => { harness.resetCursor(); return nodes(ConfigurationSanitizerPanel({})) }
  const original = { name: 'source.conf' }
  await render().find(node => node.type === 'FileUpload').props.onChange(original)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].options.mode, 'secrets_only')
  let tree = render()
  assert.deepEqual(tree.find(node => node.type === 'TabBar').props.tabs.map(tab => tab.id), ['diff', 'sanitized'])
  await tree.find(node => node.type === 'select').props.onChange({ target: { value: 'identifiers_only' } })
  assert.equal(calls.length, 2)
  assert.equal(calls[1].file, original)
  tree = render()
  assert.deepEqual(tree.find(node => node.type === 'TabBar').props.tabs.map(tab => tab.id), ['diff', 'sanitized', 'mapping'])
  tree.find(node => node.type === 'input' && node.props.id?.endsWith('-keywords')).props.onChange({ target: { value: 'Acme' } })
  tree = render()
  assert.equal(tree.find(node => node.type === 'Button' && node.props.children === 'Export Sanitized Config').props.disabled, true)
  await tree.find(node => node.type === 'Button' && node.props.children === 'Apply keywords').props.onClick()
  assert.equal(calls[2].file, original)
  assert.equal(calls[2].options.custom_keywords, 'Acme')
  tree = render()
  tree.find(node => node.type === 'ToolResultHeader').props.onEdit()
  assert.ok(render().some(node => node.type === 'FileUpload' && node.props.file === null))
})
