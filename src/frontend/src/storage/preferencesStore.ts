import { isDesktopApp } from '../platform/desktop/bridge.ts'
import { applyBrowserPatch, loadBrowserPreferences, resetBrowserPreference, saveBrowserPreferences } from '../platform/browser/preferences.ts'
import { loadDesktopPreferences, resetDesktopPreference, saveDesktopPreferences } from '../platform/desktop/preferences.ts'
import type { PreferencePatch, UserPreferences } from './preferencesTypes'

const emptyPreferences = (): UserPreferences => ({ schema_version: 1, excel_profiles: {}, report_columns: {} })
let current = emptyPreferences()
let initialized: Promise<void> | null = null
let writes = Promise.resolve()
const listeners = new Set<() => void>()

export function preferences(): UserPreferences { return current }
export function subscribePreferences(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}
function notify() { for (const listener of listeners) listener() }

export function initializePreferences(): Promise<void> {
  if (!initialized) {
    initialized = (async () => {
      try {
        if (isDesktopApp()) {
          let timer: ReturnType<typeof setTimeout> | undefined
          try {
            current = await Promise.race([
              loadDesktopPreferences(),
              new Promise<never>((_, reject) => {
                timer = setTimeout(() => reject(new Error('Desktop preference loading timed out')), 3000)
              }),
            ])
          } finally {
            if (timer !== undefined) clearTimeout(timer)
          }
        } else current = loadBrowserPreferences()
      } catch {
        current = loadBrowserPreferences()
      }
      notify()
    })()
  }
  return initialized
}

export async function updatePreferences(patch: PreferencePatch): Promise<void> {
  await initializePreferences()
  current = applyBrowserPatch(current, patch)
  notify()
  writes = writes.then(async () => {
    try {
      if (isDesktopApp()) await saveDesktopPreferences(patch)
      else saveBrowserPreferences(current)
    } catch { /* Keep the preference active for this run if persistence is unavailable. */ }
  })
  await writes
}

export async function resetPreference(key: string): Promise<void> {
  await initializePreferences()
  current = resetBrowserPreference(current, key)
  notify()
  writes = writes.then(async () => {
    try {
      if (isDesktopApp()) await resetDesktopPreference(key)
      else saveBrowserPreferences(current)
    } catch { /* Keep the reset active for this run if persistence is unavailable. */ }
  })
  await writes
}
