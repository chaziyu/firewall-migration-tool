import { getDesktopApi } from './bridge.ts'
import { validatePreferences } from '../browser/preferences.ts'
import type { PreferencePatch, UserPreferences } from '../../storage/preferencesTypes'

export async function loadDesktopPreferences(): Promise<UserPreferences> {
  const api = getDesktopApi()
  if (!api?.get_preferences) throw new Error('Desktop preference bridge is unavailable')
  return validatePreferences(await api.get_preferences())
}

export async function saveDesktopPreferences(patch: PreferencePatch): Promise<void> {
  const api = getDesktopApi()
  if (!api?.update_preferences) throw new Error('Desktop preference bridge is unavailable')
  if (!await api.update_preferences(patch)) throw new Error('Could not save desktop preferences')
}

export async function resetDesktopPreference(key: string): Promise<void> {
  const api = getDesktopApi()
  if (!api?.reset_preference) throw new Error('Desktop preference bridge is unavailable')
  if (!await api.reset_preference(key)) throw new Error('Could not reset desktop preference')
}
