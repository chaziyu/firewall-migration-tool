import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const css = path => readFileSync(new URL('../../src/' + path, import.meta.url), 'utf8')

test('shared motion uses short tokens without animating table geometry', () => {
  const tokens = css('styles/tokens.css')
  assert.match(tokens, /--duration-fast: 100ms/)
  assert.match(tokens, /--duration-base: 160ms/)
  assert.match(tokens, /--duration-panel: 200ms/)
  const table = css('components/common/DataTable.module.css')
  assert.match(table, /\.table :is\(thead, tbody, tr, th, td\)[^{]*\{\s*transition: none;\s*animation: none;/)
  const shell = css('components/layout/AppLayout.module.css') + '\n' + css('components/layout/Sidebar.module.css') + '\n' + css('components/layout/PageHeader.module.css')
  assert.doesNotMatch(shell, /transition:\s*(width|all)\b/)
  const primitives = css('styles/primitives.css')
  assert.match(primitives, /\.fw-panel-enter:not\(:has\(\[data-shared-table\]\)\)/)
})

test('motion preferences and popup placement remain independent', () => {
  const base = css('index.css')
  assert.doesNotMatch(base, /animation-duration:\s*0\.01ms/)
  assert.match(base, /prefers-reduced-motion: reduce/)
  const disclosure = css('components/templates/ToolbarDisclosure.module.css')
  assert.doesNotMatch(disclosure, /allow-discrete|fwContentFadeIn/)
  assert.match(disclosure, /prefers-reduced-motion: reduce/)
  const primitives = css('styles/primitives.css')
  assert.doesNotMatch(primitives, /\.fw-expander|\.fw-collapse|fwPopoverDropIn/)
  const toast = css('components/common/Toast.module.css')
  assert.match(toast, /@media \(prefers-reduced-motion: no-preference\) \{\s*\.toast \{ animation:/)
  assert.doesNotMatch(toast, /\.closing/)
})
