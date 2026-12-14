import test from 'node:test'
import assert from 'node:assert/strict'
import {
  applyBrowserPatch,
  loadBrowserPreferences,
  resetBrowserPreference,
  saveBrowserPreferences,
  validatePreferences,
} from '../src/platform/browser/preferences.ts'
import { initializePreferences, preferences, resetPreference, updatePreferences } from '../src/storage/preferencesStore.ts'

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
