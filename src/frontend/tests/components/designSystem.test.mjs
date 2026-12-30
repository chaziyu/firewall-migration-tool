import { readFileSync } from 'node:fs'
import test from 'node:test'
import assert from 'node:assert/strict'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import * as jsxRuntime from 'react/jsx-runtime'
import { loadCjs } from '../support/testHelpers.mjs'

const { Button } = loadCjs('../src/components/common/Button.tsx', { 'react/jsx-runtime': jsxRuntime })

test('button applies explicit variants and defaults to primary without parsing legacy classes', () => {
  assert.equal(Button({ children: 'Save' }).props.className, 'primary-button')
  for (const variant of ['primary', 'secondary', 'outline', 'text']) {
    assert.equal(Button({ children: 'Save', variant }).props.className, `${variant}-button`)
    assert.equal(Button({ children: 'Save', variant, className: 'extra' }).props.className, `${variant}-button extra`)
  }
  assert.equal(Button({ children: 'Save', variant: 'outline', className: 'extra' }).props.className, 'outline-button extra')
  assert.equal(Button({ children: 'Save', className: 'extra' }).props.className, 'primary-button extra')
})

test('button forwards native attributes, children, and callbacks', () => {
  let clicks = 0
  const button = Button({ children: 'Working', variant: 'secondary', size: 'compact', type: 'submit', disabled: true, 'aria-busy': true, 'aria-label': 'Save draft', onClick: () => clicks++ })
  assert.equal(button.type, 'button')
  assert.equal(button.props.className, 'secondary-button button-compact')
  assert.equal(button.props.type, 'submit')
  assert.equal(button.props.disabled, true)
  assert.equal(button.props['aria-busy'], true)
  assert.equal(button.props['aria-label'], 'Save draft')
  assert.equal(button.props.variant, undefined)
  assert.equal(button.props.size, undefined)
  assert.deepEqual(button.props.children, 'Working')
  button.props.onClick()
  assert.equal(clicks, 1)
})

const FRONTEND_SRC_DIR = fileURLToPath(new URL('../../src', import.meta.url))

test('common design-system primitives render expected semantic markup and classes', () => {
  const loadCommon = (file, exportName) =>
    loadCjs(`../src/components/common/${file}`, { 'react/jsx-runtime': jsxRuntime, './Button': { Button } })[exportName]

  const Badge = loadCommon('Badge.tsx', 'Badge')
  const badge = Badge({ children: 'Allow', variant: 'allow', className: 'extra', title: 'Permitted' })
  assert.equal(badge.type, 'span')
  assert.equal(badge.props.className, 'fw-badge fw-badge-allow extra')
  assert.equal(badge.props.title, 'Permitted')
  assert.equal(badge.props.children, 'Allow')
  assert.equal(Badge({ children: 'Default' }).props.className, 'fw-badge fw-badge-muted')

  const StatusText = loadCommon('StatusText.tsx', 'StatusText')
  const status = StatusText({ children: 'Review', tone: 'warn', className: 'extra' })
  assert.equal(status.type, 'span')
  assert.equal(status.props.className, 'inventory-tone-warn extra')
  assert.equal(status.props.children, 'Review')
  assert.equal(StatusText({ children: 'Ready' }).props.className, 'inventory-tone-neutral')

  const AlertBox = loadCommon('AlertBox.tsx', 'AlertBox')
  const warn = AlertBox({ children: 'Check cert', tone: 'warn', title: 'Notice' })
  assert.equal(warn.type, 'div')
  assert.equal(warn.props.className, 'ui-alert ui-alert-warn')
  assert.equal(warn.props.role, 'status')
  assert.equal(warn.props.children[0].type, 'strong')
  assert.equal(warn.props.children[0].props.className, 'ui-alert-title')
  assert.equal(AlertBox({ children: 'Failed', tone: 'danger' }).props.role, 'alert')
  let dismissed = 0
  const action = Button({ children: 'Reload', variant: 'secondary', size: 'compact' })
  const compact = AlertBox({ children: 'Reload clears the workspace.', title: 'New web edition available', compact: true, actions: action, onDismiss: () => dismissed++ })
  assert.equal(compact.props.className, 'ui-alert ui-alert-info ui-alert-compact')
  assert.equal(compact.props.role, 'status')
  assert.equal(compact.props.children[0].props.className, 'ui-alert-content')
  const controls = compact.props.children[1]
  assert.equal(controls.props.className, 'ui-alert-actions')
  assert.equal(controls.props.children[0], action)
  const dismiss = controls.props.children[1]
  assert.equal(dismiss.type, Button)
  assert.equal(dismiss.props.iconOnly, true)
  assert.equal(dismiss.props['aria-label'], 'Dismiss notification')
  dismiss.props.onClick()
  assert.equal(dismissed, 1)

  const CollapsibleSection = loadCommon('CollapsibleSection.tsx', 'CollapsibleSection')
  const details = CollapsibleSection({ title: 'Details', meta: '3 items', defaultOpen: true, children: 'Body' })
  assert.equal(details.type, 'details')
  assert.equal(details.props.className, 'ui-collapsible')
  assert.equal(details.props.open, true)
  const summary = details.props.children[0]
  assert.equal(summary.type, 'summary')
  assert.equal(summary.props.className, 'ui-collapsible-summary')
  assert.equal(summary.props.children[1].props.className, 'ui-collapsible-meta')

  const PropertyTable = loadCjs('../src/components/common/PropertyTable.tsx', {
    'react/jsx-runtime': jsxRuntime,
    './PropertyTable.module.css': new Proxy({}, { get: (_t, prop) => String(prop) }),
  }).PropertyTable
  const grid = PropertyTable({
    items: [
      { key: 'vendor', label: 'Vendor', value: 'FortiGate' },
      { key: 'ip', label: 'IP', value: '10.0.0.1', mono: true },
      { key: 'count', label: 'Count', value: 0 },
    ],
  })
  const dl = grid.props.children
  assert.equal(dl.type, 'dl')
  assert.equal(dl.props['data-property-table'], '')
  assert.equal(dl.props['data-property-columns'], 'auto')
  const rows = dl.props.children
  assert.equal(rows.length, 3)
  assert.equal(rows[0].props.children[1].props['data-property-value'], '')
  assert.equal(rows[0].props.children[1].props.className, undefined)
  assert.equal(rows[1].props.children[1].props.className, 'mono')
  assert.equal(rows[2].props.className, 'row full')
  assert.equal(rows[2].props.children[1].props.children.props.children, 0)
  const single = PropertyTable({
    columns: 'single',
    items: [{ key: 'ev', label: 'Evidence', value: 'Complete value', wide: true }],
  })
  assert.equal(single.props.children.props['data-property-columns'], 'single')
  assert.equal(single.props.children.props.children[0].props.className, 'row full wide')
  assert.equal(single.props.children.props.children[0].props.children[1].props.children.props.children, 'Complete value')
})

async function collectSourceFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true })
  const files = []
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...await collectSourceFiles(fullPath))
    } else if (/\.(css|ts|tsx)$/.test(entry.name)) {
      files.push(fullPath)
    }
  }
  return files
}

test('all CSS var(--*) references resolve to defined design tokens', async () => {
  const files = await collectSourceFiles(FRONTEND_SRC_DIR)
  const defined = new Set()
  const fileContents = []

  for (const filePath of files) {
    const content = await readFile(filePath, 'utf8')
    fileContents.push({ filePath, content })
    if (filePath.endsWith('.css')) {
      for (const match of content.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)) {
        defined.add(match[1])
      }
    } else {
      for (const match of content.matchAll(/setProperty\(\s*['"](--[a-zA-Z0-9_-]+)['"]/g)) {
        defined.add(match[1])
      }
    }
  }

  const undefinedRefs = []
  for (const { filePath, content } of fileContents) {
    const relPath = path.relative(FRONTEND_SRC_DIR, filePath).replaceAll('\\', '/')
    const lines = content.split(/\r?\n/)
    for (let i = 0; i < lines.length; i++) {
      for (const match of lines[i].matchAll(/var\(\s*(--[a-zA-Z0-9_-]+)/g)) {
        const token = match[1]
        if (!defined.has(token)) {
          undefinedRefs.push(`${relPath}:${i + 1} -> ${token}`)
        }
      }
    }
  }

  assert.deepEqual(
    undefinedRefs,
    [],
    `Found undefined CSS custom properties:\n${undefinedRefs.join('\n')}`,
  )
})

test('App imports shared primitives directly without a retired global stylesheet', async () => {
  const appSource = await readFile(path.join(FRONTEND_SRC_DIR, 'App.tsx'), 'utf8')
  assert.match(appSource, /^import ['"]\.\/styles\/primitives\.css['"]/m)
  assert.ok(!(await readdir(FRONTEND_SRC_DIR)).includes('App.css'),
    'Do not recreate App.css; colocate feature styles in their owning modules.')
})


test('ScrollableStrip exposes native horizontal navigation without redundant arrow buttons', () => {
  const { ScrollableStrip } = loadCjs('../src/components/common/ScrollableStrip.tsx', {
    react: { useRef: () => ({ current: null }), useEffect: () => {} },
    'react/jsx-runtime': jsxRuntime,
  })
  const strip = ScrollableStrip({ activeKey: 'a', role: 'tablist', 'aria-label': 'Subsections', children: 'Tabs' })
  const viewport = strip.props.children
  assert.equal(viewport.type, 'div')
  assert.equal(viewport.props.role, 'tablist')
  assert.equal(viewport.props['aria-label'], 'Subsections')
  assert.equal(viewport.props.children, 'Tabs')
  assert.equal(typeof viewport.props.onFocus, 'function')
})

test('segmented view modes use explicit pressed state and keep text labels', () => {
  const { TabBar } = loadCjs('../src/components/templates/TabBar.tsx', {
    'react/jsx-runtime': jsxRuntime, '../common/ScrollableStrip': { ScrollableStrip: 'ScrollableStrip' }, '../common/tabKeyboard': {},
  })
  let changed
  const view = TabBar({ variant: 'segmented', activeId: 'diagram', ariaLabel: 'Topology view', onChange: id => { changed = id },
    tabs: [{ id: 'table', label: 'Table', icon: 'table' }, { id: 'diagram', label: 'Diagram', icon: 'diagram' }] })
  assert.equal(view.props.role, 'group')
  assert.equal(view.props['aria-label'], 'Topology view')
  assert.deepEqual(view.props.children.map(button => button.props['aria-pressed']), [false, true])
  assert.deepEqual(view.props.children.map(button => button.props.children[1].props.children), ['Table', 'Diagram'])
  assert.ok(view.props.children.every(button => button.props.children.length === 2), 'No trailing checkmark slot')
  assert.equal(view.props.children[1].props.children[0].type, 'svg')
  view.props.children[0].props.onClick()
  assert.equal(changed, 'table')
})

test('compact icon buttons share a square geometry variant without forwarding iconOnly', () => {
  const icon = Button({ children: '×', variant: 'secondary', size: 'compact', iconOnly: true, 'aria-label': 'Close' })
  assert.equal(icon.props.className, 'secondary-button button-compact button-icon')
  assert.equal(icon.props.iconOnly, undefined)
  assert.equal(icon.props['aria-label'], 'Close')
  const label = Button({ children: 'Expand', variant: 'secondary', size: 'compact' })
  assert.equal(label.props.className, 'secondary-button button-compact')
})

test('inspector headers do not override shared button geometry or typography', async () => {
  const source = await readFile(path.join(FRONTEND_SRC_DIR, 'features/report/SourceReport.css'), 'utf8')
  const details = await readFile(path.join(FRONTEND_SRC_DIR, 'features/report/ReportDetails.css'), 'utf8')
  assert.doesNotMatch(source, /\.finding-inspector-header\s+button\s*\{/)
  assert.doesNotMatch(details, /\.fw-drawer-nav-group\s+button\s*\{/)
  assert.doesNotMatch(details, /\.fw-drawer-header-actions\s*>\s*:is\(\.fw-drawer-expand-btn/)
})

// Compact notices keep the title and first paragraph in one wrapping text flow.
test('compact alert title and description share the inline layout', () => {
  const css = readFileSync(new URL('../../src/styles/primitives.css', import.meta.url), 'utf8')
  assert.match(css, /\.ui-alert-compact \.ui-alert-title \+ p\s*\{[^}]*display:\s*inline/)
})

test('report table layout separates categories from toolbar and result content', () => {
  const { ReportTableLayout } = loadCjs('../src/components/templates/ReportTableLayout.tsx', { 'react/jsx-runtime': jsxRuntime })
  const categories = { type: 'category-control' }
  const toolbar = { type: 'toolbar' }
  const table = { type: 'table' }
  const layout = ReportTableLayout({ categories, children: [toolbar, table] })
  assert.equal(layout.props['data-report-table-layout'], 'full')
  const [categoryRow, body] = layout.props.children
  assert.equal(categoryRow.props['data-report-categories'], 'true')
  assert.equal(categoryRow.props.children, categories)
  assert.deepEqual(body, [toolbar, table])
  const controls = ReportTableLayout({ controlsOnly: true, children: toolbar })
  assert.equal(controls.props['data-report-table-layout'], 'controls')
  assert.equal(controls.props.children[1], toolbar)
  const action = { type: 'button', props: { children: 'CSV' } }
  const inline = ReportTableLayout({ controlsOnly: true, categories, categoryActions: action })
  assert.equal(inline.props.children[0].props['data-report-categories'], 'true')
  const [scrollWrap, actionsWrap] = inline.props.children[0].props.children.props.children
  assert.equal(scrollWrap.props.children, categories)
  assert.equal(actionsWrap.props.children, action)
  const css = readFileSync(new URL('../../src/components/templates/ReportTableLayout.module.css', import.meta.url), 'utf8')
  assert.match(css, /gap:\s*var\(--navigation-level-gap\)/)
})
