import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { fileURLToPath } from 'node:url'
import { buildColorTheme, contrastRatio, DEFAULT_COLOR, hexToHsv, hsvToHex, normalizeHex } from '../../src/styles/themeColor.ts'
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

test('browser preference loading migrates theme and color and validates stored values', () => {
  const previous = globalThis.localStorage
  globalThis.localStorage = memoryStorage({ 'fwmigrate-theme': 'dark', 'fwmigrate-color': '#367FA0' })
  try {
    const migrated = loadBrowserPreferences()
    assert.equal(migrated.theme, 'dark')
    assert.equal(migrated.theme_color, '#367fa0')
    globalThis.localStorage.setItem('fwmigrate-user-preferences', '{broken')
    assert.equal(loadBrowserPreferences().theme, 'dark')
    const validated = validatePreferences({
      theme: 'sepia', theme_color: 'red',
      excel_profiles: { fortigate: 'full', unknown: 'fast' },
      report_columns: { 'fortigate:interface_topology': ['name', 'allowaccess'], 'bad:key': ['name'] },
    })
    assert.equal(validated.theme, undefined)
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


test('default workspace color matches the default blue primary theme', () => {
  assert.equal(DEFAULT_COLOR, '#2563eb')
})

test('stored and typed colors accept only six-digit hex values', () => {
  assert.equal(normalizeHex('  #A0B1C2  '), '#a0b1c2')
  assert.equal(normalizeHex('798777'), '#798777')
  for (const value of [null, undefined, {}, 123456, '', '#fff', '#12345678', '#xxxxxx', 'red', 'var(--canvas)', '#123456;']) {
    assert.equal(normalizeHex(value), null)
  }
  assert.throws(() => buildColorTheme('invalid', 'light'), /six-digit hex/)
})

test('wheel coordinates preserve primary colors, neutrals, and arbitrary hex selections', () => {
  for (const hex of ['#000000', '#ffffff', '#888888', '#ff0000', '#00ff00', '#0000ff', '#ffff00', '#00ffff', '#ff00ff', '#798777', '#367fa0', '#123456']) {
    assert.equal(hsvToHex(hexToHsv(hex)), hex)
  }
  assert.equal(hsvToHex({ hue: 360, saturation: 1, value: 1 }), '#ff0000')
  assert.equal(hsvToHex({ hue: 120, saturation: 0, value: 1 }), '#ffffff')
  assert.equal(hsvToHex({ hue: 240, saturation: 1, value: 0 }), '#000000')
})

test('custom themes keep readable text and buttons for bright, dark, and saturated selections', () => {
  for (const r of [0, 64, 128, 192, 255]) for (const g of [0, 64, 128, 192, 255]) for (const b of [0, 64, 128, 192, 255]) {
    const seed = `#${[r, g, b].map(value => value.toString(16).padStart(2, '0')).join('')}`
    for (const mode of ['light', 'dark']) {
      const theme = buildColorTheme(seed, mode)
      for (const fg of ['--text-heading', '--text-main', '--text-muted', '--color-primary']) {
        for (const bg of ['--canvas', '--surface', '--surface-muted', '--surface-hover', '--bg-input', '--color-primary-subtle']) {
          assert.ok(contrastRatio(theme[fg], theme[bg]) >= 4.5, `${seed}/${mode}: ${fg} on ${bg}`)
        }
      }
      for (const bg of ['--color-primary', '--color-primary-hover']) {
        assert.ok(contrastRatio(theme['--color-on-primary'], theme[bg]) >= 4.5, `${seed}/${mode}: button on ${bg}`)
      }
      if (mode === 'dark') for (const fg of ['--line-strong']) {
        for (const bg of ['--canvas', '--surface', '--surface-muted', '--surface-hover', '--bg-input', '--color-primary-subtle']) {
          assert.ok(contrastRatio(theme[fg], theme[bg]) >= 3, `${seed}/${mode}: ${fg} on ${bg}`)
        }
      }
      for (const bg of ['--button-primary-fill', '--button-primary-hover']) {
        assert.ok(contrastRatio(theme['--button-primary-text'], theme[bg]) >= 4.5, `${seed}/${mode}: filled button on ${bg}`)
      }
      if (mode === 'dark') {
        assert.equal(theme['--canvas'], '#101113')
        assert.equal(theme['--surface'], '#1a1c1f')
        assert.equal(theme['--bg-input'], '#16181b')
      }
      for (const semantic of ['--danger', '--warning', '--success', '--terminal-error', '--terminal-success']) assert.equal(theme[semantic], undefined)
    }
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

test('PWA manifest and initial HTML use a neutral light title bar independently of the accent', () => {
  const manifest = JSON.parse(readFileSync(new URL('../../public/manifest.webmanifest', import.meta.url), 'utf8'))
  const html = readFileSync(new URL('../../index.html', import.meta.url), 'utf8')
  assert.equal(manifest.theme_color, '#ffffff')
  assert.match(html, /<meta name="theme-color" content="#ffffff"\s*\/?>/)
  assert.equal(DEFAULT_COLOR, '#2563eb')
})

test('default graphite dark palette has accessible text, controls and action colors', () => {
  const css = readFileSync(new URL('../../src/styles/themes.css', import.meta.url), 'utf8')
  const tokens = Object.fromEntries([...css.matchAll(/(--[\w-]+):\s*(#[0-9a-f]{6});/gi)].map(match => [match[1], match[2]]))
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
  ]) assert.ok(contrastRatio(tokens[fg], tokens[bg]) >= minimum, `${fg} on ${bg}`)
})


test('table separators remain independent of panel and accent colors', () => {
  const light = readFileSync(new URL('../../src/styles/tokens.css', import.meta.url), 'utf8')
  const dark = readFileSync(new URL('../../src/styles/themes.css', import.meta.url), 'utf8')
  for (const css of [light, dark]) {
    const tokens = Object.fromEntries([...css.matchAll(/(--[\w-]+):\s*(#[0-9a-f]{6});/gi)].map(m => [m[1], m[2]]))
    assert.ok(contrastRatio(tokens['--table-border'], tokens['--surface']) >= 1.9)
    assert.ok(contrastRatio(tokens['--table-header-border'], tokens['--surface-muted']) > contrastRatio(tokens['--table-border'], tokens['--surface-muted']))
    assert.notEqual(tokens['--table-border'], tokens['--line-divider'])
  }
  for (const mode of ['light', 'dark']) assert.equal(buildColorTheme('#ff0000', mode)['--table-border'], undefined)
})
