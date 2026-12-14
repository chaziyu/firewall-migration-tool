import test from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createSharedVite } from '../../support/testHelpers.mjs'

const vite = createSharedVite()
test.before(vite.beforeHook)
test.after(vite.afterHook)

test('PortableCliPanel renders Mode 5 controls for loaded FortiGate config', async () => {
  const { PortableCliPanel } = await vite.load('/src/features/portableCli/PortableCliPanel.tsx')
  const html = renderToStaticMarkup(
    createElement(PortableCliPanel, {
      vendor: 'fortigate',
      sourceEvidence: { vendor: 'fortigate', source_text: 'config system global\nend', source_name: 'edge.conf' },
      currentFilename: 'edge.conf',
    }),
  )
  assert.ok(html.includes('Mode 5 · Portable CLI (FortiGate)'))
  assert.ok(html.includes('Copy portable FortiGate CLI by part'))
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
  assert.ok(html.includes('Mode 5 · Portable CLI (FortiGate)'))
  assert.ok(html.includes('Drop a FortiGate configuration file here'))
  assert.ok(html.includes('Generate Portable CLI'))
})
