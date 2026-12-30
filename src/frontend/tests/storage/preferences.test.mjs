import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { fileURLToPath } from 'node:url'
import { contrastRatio } from '../support/testHelpers.mjs'
import {
  applyBrowserPatch,
  loadBrowserPreferences,
  resetBrowserPreference,
  saveBrowserPreferences,
  validatePreferences,
} from '../../src/platform/browser/preferences.ts'
import { initializePreferences, preferences, resetPreference, updatePreferences } from '../../src/storage/preferencesStore.ts'

function memoryStorage(seed = {}) {
  const values = new Map(Object.entries(seed))
  return {
    getItem(key) { return values.get(key) ?? null },
    setItem(key, value) { values.set(key, String(value)) },
    removeItem(key) { values.delete(key) },
  }
}

test('browser preference loading migrates theme, discards legacy color, and validates stored values', () => {
  const previous = globalThis.localStorage
  globalThis.localStorage = memoryStorage({ 'fwmigrate-theme': 'dark', 'fwmigrate-color': '#367FA0' })
  try {
    const migrated = loadBrowserPreferences()
    assert.equal(migrated.theme, 'dark')
    assert.equal('theme_color' in migrated, false)
    assert.equal(globalThis.localStorage.getItem('fwmigrate-color'), null)
    globalThis.localStorage.setItem('fwmigrate-user-preferences', '{broken')
    assert.equal(loadBrowserPreferences().theme, 'dark')
    const validated = validatePreferences({
      theme: 'sepia', theme_color: '#367fa0',
      excel_profiles: { fortigate: 'full', unknown: 'fast' },
      report_columns: { 'fortigate:interface_topology': ['name', 'allowaccess'], 'bad:key': ['name'] },
    })
    assert.equal(validated.theme, undefined)
    assert.equal('theme_color' in validated, false)
    assert.deepEqual(validated.excel_profiles, { fortigate: 'full' })
    assert.deepEqual(validated.report_columns, { 'fortigate:interface_topology': ['name', 'allowaccess'] })
  } finally {
    if (previous === undefined) delete globalThis.localStorage
    else globalThis.localStorage = previous
  }
})

test('preference patches merge per vendor and table, and table reset leaves other preferences intact', () => {
  const initial = validatePreferences({
    theme: 'dark', excel_profiles: { fortigate: 'full' },
    report_columns: { 'fortigate:interface_topology': ['name', 'allowaccess'] },
  })
  const updated = applyBrowserPatch(initial, {
    excel_profiles: { palo_alto: 'fast' },
    report_columns: { 'fortigate:policies': ['policy_id', 'action'] },
  })
  const previous = globalThis.localStorage
  globalThis.localStorage = memoryStorage()
  try {
    saveBrowserPreferences(updated)
    assert.deepEqual(loadBrowserPreferences().report_columns, updated.report_columns)
  } finally {
    if (previous === undefined) delete globalThis.localStorage
    else globalThis.localStorage = previous
  }
  const reset = resetBrowserPreference(updated, 'report_columns:fortigate:interface_topology')
  assert.deepEqual(reset.report_columns, { 'fortigate:policies': ['policy_id', 'action'] })
  assert.deepEqual(reset.excel_profiles, { fortigate: 'full', palo_alto: 'fast' })
  assert.equal(reset.theme, 'dark')
})

test('desktop preferences use only the restricted native bridge and survive workspace-independent updates', async () => {
  const previousWindow = globalThis.window
  const calls = []
  globalThis.window = { pywebview: { api: {
    async get_preferences() { calls.push('get'); return { theme: 'dark', report_columns: { 'fortigate:policies': ['name', 'action'] } } },
    async update_preferences(patch) { calls.push(['update', patch]); return true },
    async reset_preference(key) { calls.push(['reset', key]); return true },
  } } }
  try {
    await initializePreferences()
    assert.equal(preferences().theme, 'dark')
    assert.deepEqual(preferences().report_columns['fortigate:policies'], ['name', 'action'])
    await updatePreferences({ excel_profiles: { fortigate: 'full' } })
    await resetPreference('report_columns:fortigate:policies')
    assert.deepEqual(calls, [
      'get',
      ['update', { excel_profiles: { fortigate: 'full' } }],
      ['reset', 'report_columns:fortigate:policies'],
    ])
  } finally {
    if (previousWindow === undefined) delete globalThis.window
    else globalThis.window = previousWindow
  }
})


test('early theme bootstrap synchronizes PWA chrome with saved theme and safe defaults', () => {
  const script = readFileSync(fileURLToPath(new URL('../../public/theme-init.js', import.meta.url)), 'utf8')
  const makeDocument = () => {
    const meta = { content: 'light' }
    const chrome = { content: '#ffffff' }
    const document = {
      documentElement: { dataset: {} },
      querySelector: selector => selector === 'meta[name="theme-color"]' ? chrome : meta,
    }
    return { document, meta, chrome }
  }
  for (const [seed, expected] of [
    [{ 'fwmigrate-theme': 'dark' }, 'dark'],
    [{ 'fwmigrate-theme': 'light' }, 'light'],
    [{ 'fwmigrate-theme': 'invalid' }, 'light'],
    [{}, 'light'],
    [{ 'fwmigrate-user-preferences': '{"theme":"dark"}', 'fwmigrate-theme': 'light' }, 'dark'],
    [{ 'fwmigrate-user-preferences': '{"theme":"light"}', 'fwmigrate-theme': 'dark' }, 'light'],
    [{ 'fwmigrate-user-preferences': '{broken', 'fwmigrate-theme': 'dark' }, 'dark'],
  ]) {
    const { document, meta, chrome } = makeDocument()
    runInNewContext(script, { document, localStorage: memoryStorage(seed) })
    assert.equal(document.documentElement.dataset.theme, expected)
    assert.equal(meta.content, expected)
    assert.equal(chrome.content, expected === 'dark' ? '#0f172a' : '#ffffff')
  }
  const blocked = makeDocument()
  runInNewContext(script, { document: blocked.document, localStorage: { getItem() { throw new Error('blocked') } } })
  assert.equal(blocked.document.documentElement.dataset.theme, 'light')
  assert.equal(blocked.meta.content, 'light')
  assert.equal(blocked.chrome.content, '#ffffff')
})

test('PWA manifest and initial HTML use a neutral light title bar', () => {
  const manifest = JSON.parse(readFileSync(new URL('../../public/manifest.webmanifest', import.meta.url), 'utf8'))
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8')
  assert.equal(manifest.theme_color, '#ffffff')
  assert.match(html, /<meta name="theme-color" content="#ffffff"\s*\/?>/)
})

function parsePaletteBlocks() {
  const css = readFileSync(new URL('../../src/styles/themes.css', import.meta.url), 'utf8')
  const lightBlock = css.match(/:root\s*\{([^}]*)\}/)?.[1] ?? ''
  const darkBlock = css.match(/:root\[data-theme='dark'\]\s*\{([^}]*)\}/)?.[1] ?? ''
  const parse = (block) => Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map(m => [m[1], m[2].trim()]))
  const lightRaw = parse(lightBlock)
  const darkRaw = { ...lightRaw, ...parse(darkBlock) }
  const resolve = (map, key, seen = new Set()) => {
    const val = map[key]
    if (!val) return val
    const ref = val.match(/^var\((--[\w-]+)\)$/)
    if (ref && !seen.has(ref[1])) {
      seen.add(ref[1])
      return resolve(map, ref[1], seen)
    }
    return val
  }
  const toHex = (raw) => Object.fromEntries(Object.keys(raw).map(k => [k, resolve(raw, k)]))
  return { light: toHex(lightRaw), dark: toHex(darkRaw) }
}

test('light cool-slate palette has accessible text, controls and action colors', () => {
  const { light: tokens } = parsePaletteBlocks()
  for (const [fg, bg, minimum] of [
    ['--text-heading', '--surface', 4.5],
    ['--text-main', '--surface', 4.5],
    ['--text-muted', '--surface', 4.5],
    ['--text-muted', '--surface-muted', 4.5],
    ['--color-primary', '--surface', 4.5],
    ['--button-primary-text', '--button-primary-fill', 4.5],
    ['--button-primary-text', '--button-primary-hover', 4.5],
    ['--line-strong', '--surface', 3],
    ['--success', '--surface', 4.5],
    ['--warning', '--surface', 4.5],
    ['--danger', '--surface', 4.5],
    ['--fw-allow', '--surface', 4.5],
    ['--fw-warn', '--surface', 4.5],
    ['--fw-deny', '--surface', 4.5],
  ]) assert.ok(contrastRatio(tokens[fg], tokens[bg]) >= minimum, `light ${fg} on ${bg}`)
})

test('default graphite dark palette has accessible text, controls and action colors', () => {
  const { dark: tokens } = parsePaletteBlocks()
  for (const [fg, bg, minimum] of [
    ['--text-main', '--editor-surface', 4.5],
    ['--text-muted', '--surface-muted', 4.5],
    ['--color-primary', '--color-primary-subtle', 4.5],
    ['--color-on-primary', '--color-primary', 4.5],
    ['--button-primary-text', '--button-primary-fill', 4.5],
    ['--button-primary-text', '--button-primary-hover', 4.5],
    ['--line-strong', '--surface-hover', 3],
    ['--fw-allow', '--fw-allow-soft', 4.5],
    ['--fw-warn', '--fw-warn-soft', 4.5],
    ['--fw-deny', '--fw-deny-soft', 4.5],
  ]) assert.ok(contrastRatio(tokens[fg], tokens[bg]) >= minimum, `dark ${fg} on ${bg}`)
})


test('table separators remain independent of panel and accent colors', () => {
  const { light, dark } = parsePaletteBlocks()
  for (const tokens of [light, dark]) {
    assert.ok(contrastRatio(tokens['--table-border'], tokens['--surface']) >= 1.9)
    assert.ok(contrastRatio(tokens['--table-header-border'], tokens['--surface-muted']) > contrastRatio(tokens['--table-border'], tokens['--surface-muted']))
    assert.notEqual(tokens['--table-border'], tokens['--line-divider'])
  }
})
