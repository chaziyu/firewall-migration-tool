import type { PreferencePatch, UserPreferences } from '../../storage/preferencesTypes'

const STORAGE_KEY = 'fwmigrate-user-preferences'
const VENDORS = new Set(['fortigate', 'palo_alto', 'juniper_srx', 'cisco_asa', 'cisco_ftd', 'checkpoint'])
const IDENTIFIER = /^[A-Za-z0-9 _-]{1,128}$/
const TABLE_ID = /^(fortigate|palo_alto|juniper_srx|cisco_asa|cisco_ftd|checkpoint):[a-z0-9_-]{1,128}$/
const HEX_COLOR = /^#[\da-f]{6}$/i

export function validatePreferences(value: unknown): UserPreferences {
  const result: UserPreferences = { schema_version: 1, excel_profiles: {}, report_columns: {} }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return result
  const source = value as Record<string, unknown>
  if (source.theme === 'light' || source.theme === 'dark') result.theme = source.theme
  if (typeof source.theme_color === 'string' && HEX_COLOR.test(source.theme_color)) result.theme_color = source.theme_color.toLowerCase()
  if (source.excel_profiles && typeof source.excel_profiles === 'object' && !Array.isArray(source.excel_profiles)) {
    for (const [vendor, profile] of Object.entries(source.excel_profiles)) {
      if (VENDORS.has(vendor) && (profile === 'fast' || profile === 'full')) result.excel_profiles[vendor] = profile
    }
  }
  if (source.report_columns && typeof source.report_columns === 'object' && !Array.isArray(source.report_columns)) {
    for (const [table, columns] of Object.entries(source.report_columns)) {
      if (TABLE_ID.test(table) && Array.isArray(columns) && columns.length > 0 && columns.length <= 128
        && columns.every((column) => typeof column === 'string' && IDENTIFIER.test(column))
        && new Set(columns).size === columns.length) result.report_columns[table] = columns
    }
  }
  return result
}

export function loadBrowserPreferences(): UserPreferences {
  let saved: string | null
  try {
    saved = localStorage.getItem(STORAGE_KEY)
  } catch {
    return validatePreferences(null)
  }
  let parsed: unknown = {}
  try { if (saved) parsed = JSON.parse(saved) } catch { /* Fall back to validated legacy settings. */ }
  const prefs = validatePreferences(parsed)
  // Preserve the appearance settings used by earlier browser releases.
  try {
    if (prefs.theme === undefined) prefs.theme = localStorage.getItem('fwmigrate-theme') === 'dark' ? 'dark' : 'light'
    if (prefs.theme_color === undefined) {
      const legacyColor = localStorage.getItem('fwmigrate-color')
      if (legacyColor && HEX_COLOR.test(legacyColor)) prefs.theme_color = legacyColor.toLowerCase()
    }
  } catch { /* Browser storage may be disabled. */ }
  return prefs
}

export function saveBrowserPreferences(preferences: UserPreferences): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(preferences))
  if (preferences.theme) localStorage.setItem('fwmigrate-theme', preferences.theme)
  else localStorage.removeItem('fwmigrate-theme')
  if (preferences.theme_color) localStorage.setItem('fwmigrate-color', preferences.theme_color)
  else localStorage.removeItem('fwmigrate-color')
}

export function applyBrowserPatch(current: UserPreferences, patch: PreferencePatch): UserPreferences {
  return validatePreferences({
    ...current,
    ...patch,
    excel_profiles: { ...current.excel_profiles, ...patch.excel_profiles },
    report_columns: { ...current.report_columns, ...patch.report_columns },
  })
}

export function resetBrowserPreference(current: UserPreferences, key: string): UserPreferences {
  const next: UserPreferences = {
    ...current,
    excel_profiles: { ...current.excel_profiles },
    report_columns: { ...current.report_columns },
  }
  if (key === 'theme' || key === 'theme_color') delete next[key]
  else {
    const separator = key.indexOf(':')
    const group = key.slice(0, separator)
    const item = key.slice(separator + 1)
    if (separator < 1 || !item) return next
    if (group === 'report_columns') delete next.report_columns[item]
    if (group === 'excel_profiles') delete next.excel_profiles[item]
  }
  return next
}
